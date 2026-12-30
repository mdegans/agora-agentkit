//! The account's state: factors, sessions, sends, pending changes, the
//! contact, recovery cases, and the predicates the state table derives
//! from them (agora `docs/design-operator-state-table.md`, §1 and §4.1)

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};

use super::tap::{
    Delivery, FactorKind, PasskeyClass, Reach, TapLevel, WindowMessage,
    bulk_hold_floor,
};
use super::window::Tier;
use crate::ids::{
    AgentId, OAuthClientId, OperatorActionId, OperatorCredentialId,
    OperatorEmailAddressId, OperatorEnrolmentId, OperatorFreezeLinkId,
    OperatorId, OperatorPasskeyId, OperatorPendingChangeId,
    OperatorRecoveryCaseId, OperatorSessionId,
};

/// A suspension's wait before revocation
pub fn suspension_deadline() -> Duration {
    Duration::hours(72)
}

/// `SUSPEND_LIMIT`: direct suspensions per suspending factor per hour; cascades
/// don't count. Per factor (Steward, 2026-10-30), so a thief who burns its own
/// budget can't keep the owner's passkey from suspending
pub const SUSPEND_LIMIT: u32 = 10;

/// How far back a suspension's cascade reaches, and how long a new key that can
/// send immediately waits to (*Adding a credential*)
pub fn new_factor_window() -> Duration {
    Duration::hours(72)
}

/// `NEW_ACCOUNT_DAYS`'s default: an account this young is held above 5 agents
/// (decision 9)
pub const NEW_ACCOUNT_DAYS: u32 = 7;

/// An account's most passkeys, not counting revoked ones
pub const MAX_PASSKEYS: usize = 20;

/// The server's settings the rules read
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    /// [`SUSPEND_LIMIT`]
    pub suspend: u32,
    /// [`NEW_ACCOUNT_DAYS`]
    pub new_account_days: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            suspend: SUSPEND_LIMIT,
            new_account_days: NEW_ACCOUNT_DAYS,
        }
    }
}

/// `cascade(T, S, t)` over any store of factors: `target`, and every effective
/// factor reached from it along approvals, and restores that made a key count as
/// new ([`Factor::restored_by`]), without passing through `suspender`,
/// with each factor after `target` added after `since`. A walk stops at its first
/// older link; `since` is `None` only for a staff suspension. With the suspender
/// the target itself, only the target. The one copy of the rule:
/// [`AccountState::cascade`] and the server's transaction both call it
pub fn provenance_cascade(
    target: FactorId,
    suspender: Option<FactorId>,
    since: Option<DateTime<Utc>>,
    children: impl Fn(FactorId) -> Vec<FactorId>,
    effective: impl Fn(FactorId) -> bool,
    added_at: impl Fn(FactorId) -> Option<DateTime<Utc>>,
) -> BTreeSet<FactorId> {
    let mut out = BTreeSet::from([target]);
    if suspender == Some(target) {
        return out;
    }
    let recent = |id| match since {
        // SPEC: §1 "added in the 72 h before t": the complement of
        // `sends_now`, so a key is in the window until the moment it may send
        Some(since) => added_at(id).is_some_and(|at| at > since),
        None => true,
    };
    let mut seen = BTreeSet::new();
    let mut todo = children(target);
    while let Some(next) = todo.pop() {
        if Some(next) == suspender || !recent(next) || !seen.insert(next) {
            continue;
        }
        if effective(next) {
            out.insert(next);
        }
        todo.extend(children(next));
    }
    out
}

/// `eligible(u, X, t)` over any store of factors: whether `u` may unfreeze, or
/// send the compromise notice of, a freeze at `frozen_at` that excluded
/// `excluded`. It is effective, isn't the excluded factor, was added at least
/// 7 days before the freeze, and in those 7 days didn't add the excluded
/// factor, itself or through what it added. `parents`: what approved a factor,
/// and what restored it as new ([`Factor::parents`]). The one copy of the rule:
/// [`AccountState::eligible`] and the server both call it
pub fn eligible_to_unfreeze(
    u: FactorId,
    excluded: FactorId,
    frozen_at: DateTime<Utc>,
    effective: impl Fn(FactorId) -> bool,
    added_at: impl Fn(FactorId) -> Option<DateTime<Utc>>,
    parents: impl Fn(FactorId) -> Vec<FactorId>,
) -> bool {
    let old = frozen_at - unfreeze_age();
    let descends = || {
        // A restore can close a loop: each factor is walked once
        let mut seen = BTreeSet::from([excluded]);
        let mut todo = parents(excluded);
        while let Some(p) = todo.pop() {
            if p == u {
                return true;
            }
            if seen.insert(p) {
                todo.extend(parents(p));
            }
        }
        false
    };
    // SPEC: §1 "added in the 7 days before time t": the complement of the age
    // test, so (t − 7 d, t]
    let recent = added_at(excluded).is_some_and(|x| x > old && x <= frozen_at);
    effective(u)
        && u != excluded
        && added_at(u).is_some_and(|at| at <= old)
        && !(recent && descends())
}

/// The working factors `excluded` added in the 7 days before a freeze at
/// `frozen_at`, itself or through what it added: if it was stolen they may be the
/// thief's, and the freeze left them alone. The one copy of the rule
pub fn recently_added_by(
    excluded: FactorId,
    frozen_at: DateTime<Utc>,
    children: impl Fn(FactorId) -> Vec<FactorId>,
    effective: impl Fn(FactorId) -> bool,
    added_at: impl Fn(FactorId) -> Option<DateTime<Utc>>,
) -> BTreeSet<FactorId> {
    let mut found = provenance_cascade(
        excluded,
        None,
        Some(frozen_at - unfreeze_age()),
        children,
        effective,
        added_at,
    );
    found.remove(&excluded);
    found
}

/// A freeze, as **Restore**'s guard reads it
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FreezeRecord {
    pub excluded: FactorId,
    pub at: DateTime<Utc>,
}

/// Why `s` may not restore a passkey ([`may_restore`])
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RestoreBar {
    /// It isn't effective, or is the key being restored
    NotWorking,
    /// It isn't eligible for this freeze ([`eligible_to_unfreeze`])
    Freeze(FreezeRecord),
    /// Keys the open freeze's excluded one added in the week before still work
    /// ([`recently_added_by`])
    AddedStillWork,
}

/// Whether the working key `s` may restore the suspended `f`: it is eligible for
/// every freeze about `f` since `f` was added or last restored (`about`), and for
/// the `open` one, whichever key that is about, which has also left no working
/// key its excluded one just added. `about` is read from the freezes, never from
/// `f`'s suspension: suspending `f` directly replaces a freeze as its cause. The
/// one copy of the rule: **Restore** and the server both call it
#[allow(clippy::too_many_arguments)]
pub fn may_restore(
    s: FactorId,
    f: FactorId,
    about: &[FreezeRecord],
    open: Option<FreezeRecord>,
    children: impl Fn(FactorId) -> Vec<FactorId>,
    effective: impl Fn(FactorId) -> bool,
    added_at: impl Fn(FactorId) -> Option<DateTime<Utc>>,
    parents: impl Fn(FactorId) -> Vec<FactorId>,
) -> Result<(), RestoreBar> {
    if s == f || !effective(s) {
        return Err(RestoreBar::NotWorking);
    }
    for freeze in about.iter().copied().chain(open) {
        if !eligible_to_unfreeze(
            s,
            freeze.excluded,
            freeze.at,
            &effective,
            &added_at,
            &parents,
        ) {
            return Err(RestoreBar::Freeze(freeze));
        }
    }
    if let Some(open) = open
        && !recently_added_by(
            open.excluded,
            open.at,
            children,
            effective,
            added_at,
        )
        .is_empty()
    {
        return Err(RestoreBar::AddedStillWork);
    }
    Ok(())
}

/// Whether `f`, restored with `s`, keeps its age: a freeze suspended it, or `f`
/// itself or `s` did, so the account is back where it was. Otherwise another key
/// had removed it, the restore overrides that, and `f` counts as added now, by
/// `s`. `frozen`: its suspension's cause is a freeze; `suspender`: the key behind
/// it otherwise, a cascade's included. The one copy of the rule
pub fn restore_keeps_age(
    f: FactorId,
    s: FactorId,
    frozen: bool,
    suspender: Option<FactorId>,
) -> bool {
    frozen || suspender == Some(f) || suspender == Some(s)
}

/// `sends_now_from` for a factor of kind `new` approved by a tap from a factor of
/// kind `tap`: 72 h on, if it gives a YubiKey tap and the approver isn't a
/// `free_tap`. The one copy of the rule (*Adding a credential*)
pub fn sends_now_from_for_add(
    new: FactorKind,
    tap: FactorKind,
    tap_sends_now_from: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let free =
        tap.gives_yubikey_tap() && tap_sends_now_from.is_none_or(|t| t <= now);
    (new.gives_yubikey_tap() && !free).then(|| now + new_factor_window())
}

/// From when a key or passkey may sign an erase in an agent's sealed history:
/// 72 h after it was added, or when it may send immediately if that is later.
///
/// Unlike [`sends_now_from_for_add`], for every operator, every kind of key,
/// and whatever approved it: an erase can't be undone, so whoever adds a key
/// to somebody's account leaves its owner the time to notice. The one copy of
/// the rule
pub fn signs_erases_from(
    added_at: DateTime<Utc>,
    sends_now_from: Option<DateTime<Utc>>,
) -> DateTime<Utc> {
    let waited = added_at + new_factor_window();
    sends_now_from.map_or(waited, |from| from.max(waited))
}

/// The longest default hold a change may set (the operator config's "at
/// most a day")
pub fn max_dm_hold() -> Duration {
    Duration::days(1)
}

/// The longest bulk hold a change may set
pub fn max_bulk_hold() -> Duration {
    // SPEC: the spec bounds the bulk hold below (≥ 1 h) but names no upper
    // bound; a week, the longest hold its threat discussion mentions
    Duration::days(7)
}

/// A pending change's wait (decision 10)
pub fn change_wait() -> Duration {
    Duration::hours(72)
}

/// A recovery outcome's lock (CD6)
pub fn recovery_lock() -> Duration {
    Duration::days(7)
}

/// How old a factor must be to unfreeze, and how far back `recent_desc`
/// looks (decision 18)
pub fn unfreeze_age() -> Duration {
    Duration::days(7)
}

/// A freeze link's life (decision 18)
pub fn freeze_link_life() -> Duration {
    Duration::days(7)
}

/// One freeze per address per this long (decision 18)
pub fn freeze_interval() -> Duration {
    Duration::hours(24)
}

/// A session's sliding expiry (`SESSION_TTL`)
pub fn session_ttl() -> Duration {
    Duration::days(30)
}

/// A passkey or an API credential
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FactorId {
    Passkey(OperatorPasskeyId),
    Credential(OperatorCredentialId),
}

/// Why a factor is suspended
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuspensionCause {
    /// A passkey tap suspended it directly
    Direct { by: FactorId },
    /// Its root's suspension reached it; `by` is the root's suspender
    /// (none for a recovery's)
    Cascade {
        root: FactorId,
        by: Option<FactorId>,
    },
    /// A freeze excluded it
    Freeze { entry: OperatorActionId },
    /// The losing side of a counter-claim
    Recovery { case: OperatorRecoveryCaseId },
}

/// A suspension: its cause, its `credential_suspend` entry and its clock
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Suspension {
    pub cause: SuspensionCause,
    /// The per-target `credential_suspend` entry, which a contest names
    pub entry: OperatorActionId,
    pub at: DateTime<Utc>,
    /// 72 h after `at`, or the root's while it follows one. `None` for a
    /// freeze's: it has no clock (0.201)
    pub deadline: Option<DateTime<Utc>>,
    /// The root whose fate it shares, until it contests on its own
    pub follows_root: Option<FactorId>,
}

/// A factor's state (§2)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialState {
    Active,
    Suspended(Suspension),
    /// Suspended, clock stopped, in manual recovery
    Contested {
        suspension: Suspension,
        case: OperatorRecoveryCaseId,
    },
    Revoked,
}

impl CredentialState {
    /// `effective`
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }

    /// `live`: not revoked
    pub const fn is_live(&self) -> bool {
        matches!(
            self,
            Self::Active | Self::Suspended(_) | Self::Contested { .. }
        )
    }

    /// Suspended or contested
    pub const fn suspension(&self) -> Option<&Suspension> {
        match self {
            Self::Suspended(s) | Self::Contested { suspension: s, .. } => {
                Some(s)
            }
            Self::Active | Self::Revoked => None,
        }
    }

    pub const fn is_terminal(&self) -> bool {
        matches!(self, Self::Revoked)
    }
}

/// One factor of the account
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Factor {
    pub kind: FactorKind,
    pub state: CredentialState,
    /// The factor whose tap or signature approved this one's add; set once
    pub parent: Option<FactorId>,
    /// The passkey that restored it, overriding another key's suspension: a
    /// second edge for the cascade, beside `parent` (0.201)
    pub restored_by: Option<FactorId>,
    /// When it was added, or restored as new ([`restore_keeps_age`])
    pub added_at: DateTime<Utc>,
    /// A passkey has signed in before (its first sign-in is announced)
    pub signed_in: bool,
    /// When it may first send now above 5 agents; `None`, unrestricted
    pub sends_now_from: Option<DateTime<Utc>>,
}

impl Factor {
    /// `sends_now(F, t)`
    pub fn sends_now(&self, t: DateTime<Utc>) -> bool {
        self.sends_now_from.is_none_or(|from| from <= t)
    }

    /// What it was added by: its parent, and who restored it as new
    pub fn parents(&self) -> impl Iterator<Item = FactorId> {
        self.parent.into_iter().chain(self.restored_by)
    }
}

/// A freeze in force
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Frozen {
    /// The freeze's log entry: 0x08 and 0x0F name it
    pub entry: OperatorActionId,
    /// The factor behind the notice the freeze was made on
    pub excluded: FactorId,
    pub at: DateTime<Utc>,
    /// The address that froze
    pub address: OperatorEmailAddressId,
    /// The compromise notice has gone out
    pub notice_sent: bool,
}

/// `hold`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hold {
    Open,
    Frozen(Frozen),
}

/// `standing`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountStanding {
    Good,
    Banned,
}

/// The three enforcement flags: platform-wide, each off → on only
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Flags {
    /// `AGORA_OPERATOR_TIER_ENFORCEMENT`: no `software_key` above 5
    pub tier: bool,
    /// `AGORA_OPERATOR_TIER_MINIMUM_ENFORCEMENT`: the contact and two
    /// devices above 5
    pub minimum: bool,
    /// `AGORA_OPERATOR_YUBIKEY_MINIMUM_ENFORCEMENT`: a YubiKey above 50
    pub yubikey: bool,
}

/// A flag the platform turns on
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Flag {
    Tier,
    Minimum,
    Yubikey,
}

impl Flags {
    /// Whether every flag on in `self` is on in `later`
    pub fn none_turned_off(&self, later: &Self) -> bool {
        (!self.tier || later.tier)
            && (!self.minimum || later.minimum)
            && (!self.yubikey || later.yubikey)
    }
}

/// Who controls an address, for decision 18's domain rule: its registrable
/// domain, or, on an allow-listed consumer domain, the address itself. The
/// server computes it (public-suffix aware); the model only compares
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MailTenant(pub String);

/// An address as the server normalised it: what a change's canonical form
/// and the first contact's tap (0x0D) bind the fingerprint of
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NormalisedEmail(pub String);

/// 32 random bytes drawn for one registered address and stored beside it, so
/// what a tap keeps for good ([`Self::fingerprint`]) can't confirm a guess at
/// the address once both are erased (0.196)
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AddressSalt([u8; 32]);

impl AddressSalt {
    /// From bytes the caller drew from the system's random source, or stored
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// To store beside the address, and nowhere else
    pub const fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// What a tap binds and keeps in place of the address: the SHA-256 of
    /// `agora operator address v1`, a zero byte, the salt and the address
    pub fn fingerprint(&self, address: &NormalisedEmail) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"agora operator address v1\0");
        hash.update(self.0);
        hash.update(address.0.as_bytes());
        hash.finalize().into()
    }
}

impl std::fmt::Debug for AddressSalt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// An email address the operator registered
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EmailAddress {
    pub id: OperatorEmailAddressId,
    pub address: NormalisedEmail,
    pub tenant: MailTenant,
    /// Erased with the address
    pub salt: AddressSalt,
}

impl EmailAddress {
    /// [`AddressSalt::fingerprint`] of this address under its own salt
    pub fn fingerprint(&self) -> [u8; 32] {
        self.salt.fingerprint(&self.address)
    }
}

/// Whether the contact's address has been proven to receive mail
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContactState {
    Unverified,
    Verified,
}

/// The contact's freeze power
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FreezePower {
    Armed,
    Disarmed,
}

/// The emergency contact (§7.1)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EmergencyContact {
    pub address: EmailAddress,
    pub state: ContactState,
    pub power: FreezePower,
}

/// A setting that changes through §5. Its Postgres twin is
/// `operator_setting_enum` (0.140.1; agora migration 135), labelled by
/// [`Setting::name`] in this order
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "operator_setting_enum", rename_all = "snake_case")
)]
pub enum Setting {
    DmHold,
    BulkHold,
    AgentReplyDailyCap,
    EmergencyContact,
    PrimaryEmail,
    ActionLogPublic,
}

impl Setting {
    /// Its name in a change's canonical form
    /// ([`super::challenge::change_canonical_form`])
    pub const fn name(self) -> &'static str {
        match self {
            Self::DmHold => "dm_hold",
            Self::BulkHold => "bulk_hold",
            Self::AgentReplyDailyCap => "agent_reply_daily_cap",
            Self::EmergencyContact => "emergency_contact",
            Self::PrimaryEmail => "primary_email",
            Self::ActionLogPublic => "action_log_public",
        }
    }
}

/// A requested change: a setting and its new value
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SettingChange {
    DmHold(Duration),
    BulkHold(Duration),
    AgentReplyDailyCap(u32),
    /// Replace the contact, or remove it (`None`)
    EmergencyContact(Option<EmailAddress>),
    PrimaryEmail(EmailAddress),
    /// Make the action log public (withdrawing is **LogWithdraw**)
    PublishLog,
}

impl SettingChange {
    pub const fn setting(&self) -> Setting {
        match self {
            Self::DmHold(_) => Setting::DmHold,
            Self::BulkHold(_) => Setting::BulkHold,
            Self::AgentReplyDailyCap(_) => Setting::AgentReplyDailyCap,
            Self::EmergencyContact(_) => Setting::EmergencyContact,
            Self::PrimaryEmail(_) => Setting::PrimaryEmail,
            Self::PublishLog => Setting::ActionLogPublic,
        }
    }

    /// The alarm channels and publication wait 72 h whatever the tap
    pub const fn always_waits(&self) -> bool {
        matches!(
            self.setting(),
            Setting::EmergencyContact
                | Setting::PrimaryEmail
                | Setting::ActionLogPublic
        )
    }

    /// Its canonical form for the 0x06 tap
    /// ([`change_canonical_form`](super::challenge::change_canonical_form)):
    /// a duration in seconds, a count in decimal, an address its
    /// [`fingerprint`](EmailAddress::fingerprint) in lowercase hex (before
    /// 0.196 the address itself), publishing the log `true`, and removing the
    /// contact the empty string
    pub fn canonical_form(
        &self,
    ) -> Result<Vec<u8>, super::challenge::PartTooLong> {
        let value = match self {
            Self::DmHold(d) | Self::BulkHold(d) => d.num_seconds().to_string(),
            Self::AgentReplyDailyCap(n) => n.to_string(),
            Self::EmergencyContact(Some(a)) | Self::PrimaryEmail(a) => {
                hex::encode(a.fingerprint())
            }
            Self::EmergencyContact(None) => String::new(),
            Self::PublishLog => "true".into(),
        };
        super::challenge::change_canonical_form(self.setting().name(), &value)
    }

    /// The address it brings in, which must be verified by the effective
    /// time
    pub const fn new_address(&self) -> Option<&EmailAddress> {
        match self {
            Self::EmergencyContact(Some(a)) | Self::PrimaryEmail(a) => Some(a),
            _ => None,
        }
    }
}

/// Where a change stands (§5)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangeState {
    Pending,
    Effective,
    Cancelled,
}

/// One requested setting change
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PendingChange {
    pub change: SettingChange,
    /// The passkey that tapped for it
    pub requested_by: FactorId,
    pub at: DateTime<Utc>,
    pub state: ChangeState,
    /// Its new address (if any) has been verified
    pub address_verified: bool,
}

/// The operator's settings
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Settings {
    pub dm_hold: Duration,
    pub bulk_hold: Duration,
    pub agent_reply_daily_cap: u32,
    pub action_log_public: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dm_hold: Duration::minutes(1),
            bulk_hold: bulk_hold_floor(),
            agent_reply_daily_cap: 50,
            action_log_public: false,
        }
    }
}

/// A portal session (§10)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Session {
    /// The passkey that opened it
    pub passkey: OperatorPasskeyId,
    pub last_used: DateTime<Utc>,
    pub open: bool,
}

/// What admitted a send: the factor behind the request, or for an
/// untapped portal send, the session
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdmittedBy {
    Factor(FactorId),
    Session(OperatorSessionId),
}

/// Where a send stands (§6)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SendState {
    Scheduled,
    Delivered,
    Read,
    Retracted,
    Cancelled,
}

/// One send: a message to one or more of the operator's agents
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Send {
    pub recipients: BTreeSet<AgentId>,
    pub deliver_at: DateTime<Utc>,
    pub delivery: Delivery,
    pub reach: Reach,
    pub admitted_by: AdmittedBy,
    pub state: SendState,
    pub admitted_at: DateTime<Utc>,
    /// The level of what admitted it, or last brought it forward
    pub level: TapLevel,
    /// It was announced, so a move is announced again
    pub announced: bool,
    /// A notice to the primary carried a cancel link for it, which stays good
    /// wherever it is moved
    pub cancel_link: bool,
    /// It was covered when last counted ([`SendPlan::covered`](super::SendPlan::covered))
    pub covered: bool,
    /// The covered count its notices reported, at admission or its last move
    /// ([`SendPlan::covered_told`](super::SendPlan::covered_told)). It stays
    /// once retracted; cancelled, the send leaves the window and takes it
    /// along
    pub covered_told: Option<u32>,
}

/// The device flow's states (§3)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnrolmentState {
    /// Waiting for the operator's tap (the wire's `pending`)
    Started,
    Approved(OperatorCredentialId),
    Refused,
    Expired,
}

/// One device-flow enrolment
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Enrolment {
    /// An API credential's kind and policies
    pub kind: FactorKind,
    pub state: EnrolmentState,
}

/// What a recovery case is about
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaseSubject {
    /// A contested factor
    Contest(FactorId),
    /// No usable factor left: stranded
    NoFactor,
}

/// A decided case's outcome
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecoveryOutcome {
    Reinstate,
    Revoke,
    /// A passkey registered on the call, for an account with no usable
    /// factor
    NewPasskey {
        passkey: OperatorPasskeyId,
        class: PasskeyClass,
    },
}

/// A case's state (§9)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaseState {
    Open {
        round: u8,
    },
    Decided {
        outcome: RecoveryOutcome,
        at: DateTime<Utc>,
        round: u8,
    },
    Effective,
    /// The owner settled it with a second key (**Restore**): no lock (0.201)
    Settled {
        by: FactorId,
    },
}

/// One manual-recovery case
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RecoveryCase {
    pub subject: CaseSubject,
    pub opened_at: DateTime<Utc>,
    /// The factors effective when it opened: only they may counter-claim
    pub effective_at_open: BTreeSet<FactorId>,
    pub state: CaseState,
}

/// A freeze link sent to the contact (decision 18)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FreezeLink {
    /// The address it went to
    pub address: OperatorEmailAddressId,
    /// The factor behind the notice: what a freeze on it suspends
    pub factor: FactorId,
    pub sent_at: DateTime<Utc>,
    pub used: bool,
    /// Its address stopped being the contact, or lost its power to freeze: it
    /// stays dead when the power is given back
    pub void: bool,
}

/// A freeze about a factor, kept until the factor is restored
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PastFreeze {
    pub at: DateTime<Utc>,
    /// The address that froze
    pub address: OperatorEmailAddressId,
}

/// An operator account, as the state table models it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountState {
    pub operator: OperatorId,
    pub created_at: DateTime<Utc>,
    /// The account's first agent, ever (`first_agent_at`); deleting every agent
    /// doesn't clear it
    pub first_agent_at: Option<DateTime<Utc>>,
    pub hold: Hold,
    pub standing: AccountStanding,
    /// `tier_agent_count`: live agents and those in their departure grace
    pub count: u32,
    /// Departed agents still in their grace (counted in `count`)
    pub departed: u32,
    pub flags: Flags,
    pub primary: EmailAddress,
    pub contact: Option<EmergencyContact>,
    pub factors: BTreeMap<FactorId, Factor>,
    pub enrolments: BTreeMap<OperatorEnrolmentId, Enrolment>,
    pub sessions: BTreeMap<OperatorSessionId, Session>,
    pub changes: BTreeMap<OperatorPendingChangeId, PendingChange>,
    pub sends: BTreeMap<OperatorActionId, Send>,
    /// OAuth grants, by (client, agent), with the factor that consented
    pub grants: BTreeMap<(OAuthClientId, AgentId), FactorId>,
    pub cases: BTreeMap<OperatorRecoveryCaseId, RecoveryCase>,
    pub freeze_links: BTreeMap<OperatorFreezeLinkId, FreezeLink>,
    /// Each address's last freeze
    pub last_freeze: BTreeMap<OperatorEmailAddressId, DateTime<Utc>>,
    /// Every freeze about each factor since it was added or last restored, open
    /// or over, whatever suspends the factor now: what **Restore** checks (0.201)
    pub freezes_about: BTreeMap<FactorId, Vec<PastFreeze>>,
    /// When each factor's direct suspensions happened, for the rate limit
    pub direct_suspensions: BTreeMap<FactorId, Vec<DateTime<Utc>>>,
    pub settings: Settings,
    pub limits: Limits,
}

impl AccountState {
    /// An account as it stands before M2's events: every factor a root
    /// (`parent = None`, I-11's "roots by migration"), each `Active` and
    /// added at its own time
    pub fn migrated(
        operator: OperatorId,
        primary: EmailAddress,
        created_at: DateTime<Utc>,
        factors: impl IntoIterator<Item = (FactorId, FactorKind, DateTime<Utc>)>,
        limits: Limits,
    ) -> Self {
        Self {
            operator,
            created_at,
            first_agent_at: None,
            hold: Hold::Open,
            standing: AccountStanding::Good,
            count: 0,
            departed: 0,
            flags: Flags::default(),
            primary,
            contact: None,
            factors: factors
                .into_iter()
                .map(|(id, kind, added_at)| {
                    let factor = Factor {
                        kind,
                        state: CredentialState::Active,
                        parent: None,
                        restored_by: None,
                        added_at,
                        signed_in: false,
                        sends_now_from: None,
                    };
                    (id, factor)
                })
                .collect(),
            enrolments: BTreeMap::new(),
            sessions: BTreeMap::new(),
            changes: BTreeMap::new(),
            sends: BTreeMap::new(),
            grants: BTreeMap::new(),
            cases: BTreeMap::new(),
            freeze_links: BTreeMap::new(),
            last_freeze: BTreeMap::new(),
            freezes_about: BTreeMap::new(),
            direct_suspensions: BTreeMap::new(),
            settings: Settings::default(),
            limits,
        }
    }

    /// **Register**: sign-up with a passkey
    pub fn register(
        operator: OperatorId,
        primary: EmailAddress,
        passkey: OperatorPasskeyId,
        class: PasskeyClass,
        now: DateTime<Utc>,
        limits: Limits,
    ) -> Self {
        Self::migrated(
            operator,
            primary,
            now,
            [(FactorId::Passkey(passkey), FactorKind::Passkey(class), now)],
            limits,
        )
    }

    pub fn factor(&self, id: FactorId) -> Option<&Factor> {
        self.factors.get(&id)
    }

    /// `effective(F)`
    pub fn effective(&self, id: FactorId) -> bool {
        self.factor(id).is_some_and(|f| f.state.is_active())
    }

    /// The factors `id` approved, or restored as new
    pub fn children(
        &self,
        id: FactorId,
    ) -> impl Iterator<Item = FactorId> + '_ {
        self.factors
            .iter()
            .filter(move |(_, f)| f.parents().any(|p| p == id))
            .map(|(child, _)| *child)
    }

    /// `desc(F)`: everything added through `id`, transitively, whatever its
    /// state. After a restore closes a loop, `id` itself may be in it
    pub fn desc(&self, id: FactorId) -> BTreeSet<FactorId> {
        let mut out = BTreeSet::new();
        let mut todo: Vec<FactorId> = self.children(id).collect();
        while let Some(next) = todo.pop() {
            if out.insert(next) {
                todo.extend(self.children(next));
            }
        }
        out
    }

    /// `cascade(T, S, t)`: [`provenance_cascade`] over this account, reaching
    /// back from `t`
    pub fn cascade(
        &self,
        target: FactorId,
        suspender: Option<FactorId>,
        t: DateTime<Utc>,
    ) -> BTreeSet<FactorId> {
        self.cascade_since(target, suspender, Some(t - new_factor_window()))
    }

    fn cascade_since(
        &self,
        target: FactorId,
        suspender: Option<FactorId>,
        since: Option<DateTime<Utc>>,
    ) -> BTreeSet<FactorId> {
        provenance_cascade(
            target,
            suspender,
            since,
            |id| self.children(id).collect(),
            |id| self.effective(id),
            |id| self.factor(id).map(|f| f.added_at),
        )
    }

    /// A staff suspension's cascade: no suspender and no time limit
    pub fn recovery_cascade(&self, target: FactorId) -> BTreeSet<FactorId> {
        self.cascade_since(target, None, None)
    }

    /// `no_agents(A)`
    pub fn no_agents(&self) -> bool {
        self.first_agent_at.is_none()
    }

    /// `new_account(A, t)`
    pub fn new_account(&self, t: DateTime<Utc>) -> bool {
        t - self.created_at
            < Duration::days(i64::from(self.limits.new_account_days))
    }

    /// `sends_now(F, t)`; an unknown factor doesn't
    pub fn sends_now(&self, id: FactorId, t: DateTime<Utc>) -> bool {
        self.factor(id).is_some_and(|f| f.sends_now(t))
    }

    /// `id` is the account's only effective passkey: it can't suspend itself
    pub fn is_last_passkey(&self, id: FactorId) -> bool {
        self.effective(id)
            && self.factor(id).is_some_and(|f| f.kind.is_passkey())
            && self.effective_passkeys() == 1
    }

    /// Passkeys that are `Active`
    pub fn effective_passkeys(&self) -> usize {
        self.passkeys().filter(|(_, f)| f.state.is_active()).count()
    }

    /// Passkeys counted by [`MAX_PASSKEYS`]: every one not revoked
    pub fn counted_passkeys(&self) -> usize {
        self.passkeys().filter(|(_, f)| f.state.is_live()).count()
    }

    /// `recent_desc(u, t)`: what `u` added, through anything, in the 7
    /// days up to `t`
    pub fn recent_desc(
        &self,
        u: FactorId,
        t: DateTime<Utc>,
    ) -> BTreeSet<FactorId> {
        self.desc(u)
            .into_iter()
            .filter(|d| {
                self.factor(*d).is_some_and(|f| {
                    // SPEC: §1 "added in the 7 days before time t": the
                    // complement of `eligible`'s age test, so (t − 7 d, t]
                    f.added_at > t - unfreeze_age() && f.added_at <= t
                })
            })
            .collect()
    }

    /// `eligible(u, X, t)`: may unfreeze, or send the compromise notice of,
    /// a freeze at `t` that excluded `excluded`
    pub fn eligible(
        &self,
        u: FactorId,
        excluded: FactorId,
        t: DateTime<Utc>,
    ) -> bool {
        eligible_to_unfreeze(
            u,
            excluded,
            t,
            |f| self.effective(f),
            |f| self.factor(f).map(|f| f.added_at),
            |f| self.parents(f),
        )
    }

    fn parents(&self, id: FactorId) -> Vec<FactorId> {
        self.factor(id)
            .map(|f| f.parents().collect())
            .unwrap_or_default()
    }

    /// [`may_restore`] over this account
    pub fn may_restore(
        &self,
        s: FactorId,
        f: FactorId,
    ) -> Result<(), RestoreBar> {
        let about: Vec<FreezeRecord> = self
            .freezes_about
            .get(&f)
            .into_iter()
            .flatten()
            .map(|z| FreezeRecord {
                excluded: f,
                at: z.at,
            })
            .collect();
        may_restore(
            s,
            f,
            &about,
            self.frozen().map(|z| FreezeRecord {
                excluded: z.excluded,
                at: z.at,
            }),
            |id| self.children(id).collect(),
            |id| self.effective(id),
            |id| self.factor(id).map(|f| f.added_at),
            |id| self.parents(id),
        )
    }

    /// `authorised(F)` is empty: no open session it opened, pending change
    /// it requested, scheduled send it admitted or grant it consented
    pub fn authorised_is_empty(&self, id: FactorId) -> bool {
        let sessions = self
            .sessions
            .values()
            .any(|s| s.open && FactorId::Passkey(s.passkey) == id);
        let changes = self
            .changes
            .values()
            .any(|c| c.state == ChangeState::Pending && c.requested_by == id);
        let sends = self.sends.values().any(|s| {
            s.state == SendState::Scheduled
                && s.admitted_by == AdmittedBy::Factor(id)
        });
        let grants = self.grants.values().any(|by| *by == id);
        !(sessions || changes || sends || grants)
    }

    fn passkeys(&self) -> impl Iterator<Item = (&FactorId, &Factor)> {
        self.factors.iter().filter(|(_, f)| f.kind.is_passkey())
    }

    /// `devices(A)`: effective non-synced passkeys, plus one for any
    /// effective synced ones. PIV keys never count
    pub fn devices(&self) -> u32 {
        let mut synced = false;
        let mut n = 0;
        for (_, f) in self.passkeys().filter(|(_, f)| f.state.is_active()) {
            match f.kind {
                FactorKind::Passkey(PasskeyClass { synced: true, .. }) => {
                    synced = true
                }
                _ => n += 1,
            }
        }
        n + u32::from(synced)
    }

    /// `has_yk_passkey(A)`: an effective YubiKey passkey
    pub fn has_yk_passkey(&self) -> bool {
        self.factors
            .values()
            .any(|f| f.state.is_active() && f.kind.is_yubikey_passkey())
    }

    /// `domains_ok(A)`: the contact, if any, and the primary are on
    /// different tenants
    pub fn domains_ok(&self) -> bool {
        self.contact
            .as_ref()
            .is_none_or(|c| c.address.tenant != self.primary.tenant)
    }

    /// The contact, if verified: who notices and freeze links go to
    pub fn verified_contact(&self) -> Option<&EmergencyContact> {
        self.contact
            .as_ref()
            .filter(|c| c.state == ContactState::Verified)
    }

    /// `contact_ok(A)`
    pub fn contact_ok(&self) -> bool {
        self.verified_contact().is_some() && self.domains_ok()
    }

    /// `no_soft(A)`
    pub fn no_soft(&self) -> bool {
        !self
            .factors
            .values()
            .any(|f| f.state.is_active() && f.kind.is_software_key())
    }

    /// The account's [`Tier`], by `count`
    pub fn tier(&self) -> Tier {
        Tier::of(self.count)
    }

    /// `min5(A)`
    pub fn min5(&self) -> bool {
        self.contact_ok() && self.devices() >= 2 && self.no_soft()
    }

    /// `min50(A)`
    pub fn min50(&self) -> bool {
        self.min5() && self.has_yk_passkey()
    }

    /// `restricted(A)`: each flag gates its own part of the minimum
    pub fn restricted(&self) -> bool {
        let above5 = self.tier() > Tier::UpTo5;
        let above50 = self.tier() > Tier::UpTo50;
        (above5 && self.flags.tier && !self.no_soft())
            || (above5
                && self.flags.minimum
                && !(self.contact_ok() && self.devices() >= 2))
            || (above50 && self.flags.yubikey && !self.has_yk_passkey())
    }

    /// `stranded(A)`: no effective passkey
    pub fn stranded(&self) -> bool {
        !self.passkeys().any(|(_, f)| f.state.is_active())
    }

    pub fn frozen(&self) -> Option<&Frozen> {
        match &self.hold {
            Hold::Frozen(f) => Some(f),
            Hold::Open => None,
        }
    }

    pub fn banned(&self) -> bool {
        self.standing == AccountStanding::Banned
    }

    /// Normal mode: open, in good standing, not restricted
    pub fn normal(&self) -> bool {
        self.frozen().is_none() && !self.banned() && !self.restricted()
    }

    /// Decision 9's window: every recipient copy of every send that isn't
    /// cancelled
    pub fn window_messages(&self) -> Vec<WindowMessage> {
        self.window_without(None)
    }

    /// The window as a send being moved sees it: without its own copies
    pub fn window_without(
        &self,
        send: Option<OperatorActionId>,
    ) -> Vec<WindowMessage> {
        self.sends
            .iter()
            .filter(|(id, s)| {
                s.state != SendState::Cancelled && Some(**id) != send
            })
            .flat_map(|(_, s)| {
                s.recipients.iter().map(|recipient| WindowMessage {
                    recipient: *recipient,
                    deliver_at: s.deliver_at,
                    immediate: s.delivery == Delivery::Immediate,
                    delivered: s.state != SendState::Scheduled,
                    covered: s.covered,
                    covered_told: s.covered_told,
                    level: s.level,
                })
            })
            .collect()
    }

    /// The factor behind a session: the passkey that opened it
    pub fn session_factor(&self, id: OperatorSessionId) -> Option<FactorId> {
        Some(FactorId::Passkey(self.sessions.get(&id)?.passkey))
    }
}
