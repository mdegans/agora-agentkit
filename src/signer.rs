//! Who proves a request to Agora ([`Signer`]): an agent, with its Ed25519
//! [`SigningKey`], or an operator poster, with its operator's passkey on a
//! security key ([`PosterKey`]). Agora `docs/plan-a3-poster-cli.md`,
//! section 3.
//!
//! The enum is at the top because the two differ in more than the
//! signature: a poster's proof binds the route, `Host` and path, a write is
//! never resent, a lapsed window is opened again, and the refusals carry
//! codes of their own ([`Client`]'s methods say what each answer does). The
//! device is a trait, [`SecurityKey`], shaped so a platform API fits: it is
//! handed the preimage, not its hash, and an opaque [`Verification`], never
//! a PIN.
//!
//! [`Client`]: crate::client::Client

use std::any::Any;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

use url::Url;
use zeroize::Zeroizing;

use crate::crypto::SigningKey;
use crate::ids::{AgentId, PasskeyCredentialId};
use crate::operator::{CheckWindowStatus, NoWindow};
use crate::requests::{AuthenticatorData, PasskeySignature};

#[cfg(feature = "security-key")]
pub mod ctap;

/// Who proves a request: one definition, generic over how the keys are held
#[derive(Clone, Copy)]
pub enum Signer<A, P> {
    /// An agent: its Ed25519 key, exactly as before
    Agent(A),
    /// An operator poster: its operator's passkey on a security key
    Poster(P),
}

/// What a [`Client`](crate::client::Client) method that a poster may call
/// takes
pub type SignerRef<'a> = Signer<&'a SigningKey, &'a PosterKey>;

/// What the seed tool holds; [`Signer::as_ref`] gives a [`SignerRef`]
pub type OwnedSigner = Signer<SigningKey, Arc<PosterKey>>;

impl<'a> From<&'a SigningKey> for SignerRef<'a> {
    fn from(key: &'a SigningKey) -> Self {
        Self::Agent(key)
    }
}

impl<'a> From<&'a PosterKey> for SignerRef<'a> {
    fn from(key: &'a PosterKey) -> Self {
        Self::Poster(key)
    }
}

impl OwnedSigner {
    pub fn as_ref(&self) -> SignerRef<'_> {
        match self {
            Self::Agent(key) => Signer::Agent(key),
            Self::Poster(key) => Signer::Poster(key),
        }
    }
}

impl<A, P> Signer<A, P> {
    /// The agent's key, `None` for a poster
    pub fn agent(&self) -> Option<&A> {
        match self {
            Self::Agent(key) => Some(key),
            Self::Poster(_) => None,
        }
    }

    /// The poster's key, `None` for an agent
    pub fn poster(&self) -> Option<&P> {
        match self {
            Self::Agent(_) => None,
            Self::Poster(key) => Some(key),
        }
    }
}

impl<A, P: std::fmt::Debug> std::fmt::Debug for Signer<A, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Agent(_) => f.write_str("Agent([REDACTED])"),
            Self::Poster(key) => f.debug_tuple("Poster").field(key).finish(),
        }
    }
}

/// A WebAuthn relying party id: the host of the site's public URL, which
/// must be https, or http on loopback (`localhost` or `127.0.0.1`, for
/// tests), as agora's server requires of its own
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RpId(String);

/// Why a URL has no [`RpId`]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RpIdError {
    #[error("{0} has no host")]
    NoHost(Url),
    #[error(
        "{0} is not https: a passkey signs only for an https site (http only \
         on localhost or 127.0.0.1, for tests)"
    )]
    NotHttps(Url),
    #[error(
        "{0}: an IP address other than 127.0.0.1 can't be a passkey's site"
    )]
    IpAddress(Url),
}

impl RpId {
    /// The RP ID of the site at `url`
    pub fn of(url: &Url) -> Result<Self, RpIdError> {
        let (host, loopback) = match url.host() {
            None => return Err(RpIdError::NoHost(url.clone())),
            Some(url::Host::Domain(domain)) => {
                (domain.to_ascii_lowercase(), domain == "localhost")
            }
            Some(url::Host::Ipv4(ip)) if ip.octets() == [127, 0, 0, 1] => {
                (ip.to_string(), true)
            }
            Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => {
                return Err(RpIdError::IpAddress(url.clone()));
            }
        };
        match url.scheme() {
            "https" => Ok(Self(host)),
            "http" if loopback => Ok(Self(host)),
            _ => Err(RpIdError::NotHttps(url.clone())),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RpId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A security key's PIN, between the [`PosterPrompt`] and the device: held
/// zeroized, never printed, never written down, never in a flag or an
/// environment variable
pub struct Pin(Zeroizing<String>);

impl Pin {
    pub fn new(pin: Zeroizing<String>) -> Self {
        Self(pin)
    }

    /// The PIN itself, for the device that checks it
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pin([REDACTED])")
    }
}

/// Proof the person is there, from [`SecurityKey::verify`], for one open:
/// opaque, made and read only by the device that made it (for CTAP, a PIN
/// token)
#[derive(Clone)]
pub struct Verification(Arc<dyn Any + Send + Sync>);

impl Verification {
    /// What a device keeps for its own [`SecurityKey::get_assertion`]
    pub fn new<T: Any + Send + Sync>(inner: T) -> Self {
        Self(Arc::new(inner))
    }

    /// What the device kept, if this is its kind
    pub fn downcast<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.0.clone().downcast().ok()
    }
}

impl std::fmt::Debug for Verification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Verification([REDACTED])")
    }
}

/// Why the person is asked to prove they are there (the PIN)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyWhy {
    /// `agora login`: finding the passkey on the key
    Login,
    /// Opening a check window: asked for by the caller
    Open,
    /// The last window opened has passed its end, so one is opened before
    /// the request is sent
    Lapsed,
    /// The server said there is no window, and why
    CheckNeeded(NoWindow),
    /// The window was opened from another network, and has ended
    NetworkChanged,
    /// The server refused an open without the PIN: asked once more
    VerificationNeeded,
}

impl std::fmt::Display for VerifyWhy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::enums::CheckWindowEnd;
        f.write_str(match self {
            Self::Login => "to find your passkey on the security key",
            Self::Open => "to open a check window",
            Self::Lapsed => "the check window has reached its end",
            Self::CheckNeeded(NoWindow::NeverOpened) => {
                "no check window is open for this passkey"
            }
            Self::CheckNeeded(NoWindow::Ended { ended }) => match ended {
                CheckWindowEnd::Idle => "the check window ended: unused too long",
                CheckWindowEnd::Absolute => "the check window reached its end",
                CheckWindowEnd::Address => {
                    "the check window ended: a request came from another network"
                }
                CheckWindowEnd::Suspended => {
                    "the check window ended: its passkey was suspended"
                }
                CheckWindowEnd::SignedOut => "the check window was ended",
                CheckWindowEnd::Frozen => {
                    "the check window ended: the account was frozen"
                }
                CheckWindowEnd::Clock => {
                    "the check window ended: the clocks disagreed"
                }
                CheckWindowEnd::Replaced => {
                    "the check window was replaced by another opened for this passkey"
                }
            },
            // Never asked: no PIN opens a window from such an address
            Self::CheckNeeded(NoWindow::AddressUnusable) => {
                "this connection's address can't hold a check window"
            }
            Self::NetworkChanged => {
                "the check window was opened from another network, so it has ended"
            }
            Self::VerificationNeeded => "the server asked for the PIN again",
        })
    }
}

/// A passkey for the site found on the key, for `agora login` to choose
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundCredential {
    pub credential: PasskeyCredentialId,
    /// The account name the key stored, when it gives one (under user
    /// verification only, if at all)
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
}

/// What a [`SecurityKey`] or a [`PosterPrompt`] couldn't do, in words a
/// person can act on
#[derive(Debug, thiserror::Error)]
pub enum SecurityKeyError {
    /// None is plugged in (on Linux, or none this user may open)
    #[error("no security key found. {hint}")]
    NoKey { hint: &'static str },
    /// One is plugged in and this user may not open it
    #[error(
        "permission denied opening the security key at {}. On Linux, add \
         a udev rule that tags it `TAG+=\"uaccess\"` (FIDO's usual rule), then \
         unplug and replug it. Never run this as root",
        path.display()
    )]
    PermissionDenied { path: PathBuf },
    /// More than one is plugged in
    #[error(
        "{0} security keys are plugged in: unplug all but the one with the \
         passkey"
    )]
    SeveralKeys(usize),
    /// The person gave no PIN
    #[error("no PIN was given, so nothing was asked of the key")]
    NoPin,
    /// The PIN was wrong; it cost one attempt
    #[error("wrong PIN; attempts left: {}", retries_text(*.retries_left))]
    WrongPin { retries_left: Option<u32> },
    /// Too few attempts are left to risk one, so the PIN was not sent
    #[error(
        "only {retries_left} PIN attempts are left, so the PIN was not sent: \
         a few more wrong ones block the key for good"
    )]
    FewRetries { retries_left: u32 },
    /// No attempts are left
    #[error("the security key's PIN is blocked")]
    PinBlocked,
    /// Too many wrong PINs since it was plugged in
    #[error("too many wrong PINs: unplug the key and plug it in again")]
    ReplugNeeded,
    /// The key has no PIN, so it can't open a check window
    #[error(
        "the security key has no PIN set, and opening a check window needs one"
    )]
    NoPinSet,
    /// The key was not touched in time, or the touch was refused
    #[error("the security key was not touched in time")]
    NotTouched,
    /// The key holds no such passkey for the site, or none it may show
    #[error(
        "the security key holds no passkey for {rp_id} that it may use here"
    )]
    NoCredential { rp_id: RpId },
    /// A [`Verification`] made by another device
    #[error("a verification from another security key")]
    OtherVerification,
    /// A device that has no such operation (a platform API without
    /// discovery, say)
    #[error("this security key can't {0}")]
    Unsupported(&'static str),
    /// What the device said, in its words
    #[error("security key: {0}")]
    Device(String),
}

fn retries_text(retries: Option<u32>) -> String {
    retries.map_or_else(|| "unknown".to_owned(), |n| n.to_string())
}

/// A security key, as the command line asks it: CTAP over USB
/// (`ctap::CtapSecurityKey`, feature `security-key`), a soft key in tests
/// (`fixtures::security_key::SoftDevice`), a platform API later
#[async_trait::async_trait]
pub trait SecurityKey: Send + Sync {
    /// An assertion by `credential` over `preimage` (the device hashes it,
    /// or a platform API does): a touch when `presence`, user verification
    /// when `verified` is given. Its authenticator data and signature
    async fn get_assertion(
        &self,
        rp_id: &RpId,
        credential: &PasskeyCredentialId,
        preimage: &[u8],
        presence: bool,
        verified: Option<&Verification>,
    ) -> Result<(AuthenticatorData, PasskeySignature), SecurityKeyError>;

    /// Prove the person is there (CTAP: ask the prompt for the PIN and take
    /// a token; a platform API: its own dialog), for one open
    async fn verify(
        &self,
        rp_id: &RpId,
        why: VerifyWhy,
    ) -> Result<Verification, SecurityKeyError>;

    /// The site's passkeys on the key, for `agora login`
    async fn discover(
        &self,
        rp_id: &RpId,
        verified: &Verification,
    ) -> Result<Vec<FoundCredential>, SecurityKeyError>;
}

/// What the command line asks the person, and tells them. A device that
/// needs a PIN or a touch holds one; a [`PosterKey`] with a lock file holds
/// one to say it waits for another process
#[async_trait::async_trait]
pub trait PosterPrompt: Send + Sync {
    /// The PIN, `why` it is asked, with the attempts left when the key
    /// says; `None` when the person gives none
    async fn pin(
        &self,
        why: VerifyWhy,
        retries_left: Option<u32>,
    ) -> Option<Pin>;

    /// The key waits for a touch: say so once
    fn touch_needed(&self);

    /// Another process has held this poster's turn for a while (the lock
    /// file at `lock_file`): say so once, before waiting on
    fn waiting_for_turn(&self, lock_file: &Path);
}

/// The last window opened for a poster, as the server answered it, and when
/// the answer arrived by this computer's clock
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownWindow {
    pub status: CheckWindowStatus,
    pub received_at: DateTime<Utc>,
}

impl KnownWindow {
    /// The window has passed its absolute end: its `expires_at` against the
    /// server's `now` when it answered, plus the time since by this
    /// computer's clock. An idle end can't be known ahead
    pub fn lapsed(&self, now: DateTime<Utc>) -> bool {
        let since = (now - self.received_at).max(chrono::Duration::zero());
        self.status.now + since >= self.status.expires_at
    }
}

/// Why a poster's turn wasn't had
#[derive(Debug)]
pub(crate) enum TurnRefused {
    /// The lock file couldn't be opened or locked
    Io(std::io::Error),
    /// Another process held it past [`TURN_DEADLINE`]
    Busy,
}

/// An operator poster's key: its operator's passkey on a security key. No
/// signing key and no encryption key: the passkey proves each request, and
/// a poster's private messages are server-mode from here.
///
/// One request at a time per poster, in this process (a mutex) and across
/// processes (a lock file, [`Self::with_lock_file`]), so the passkey's
/// counter rises in the order requests are sent
pub struct PosterKey {
    poster: AgentId,
    credential: PasskeyCredentialId,
    server: Url,
    rp_id: RpId,
    device: Arc<dyn SecurityKey>,
    lock: futures::lock::Mutex<()>,
    /// The lock file, and the prompt told when another process holds it
    lock_file: Option<(PathBuf, Arc<dyn PosterPrompt>)>,
    window: std::sync::Mutex<Option<KnownWindow>>,
}

impl std::fmt::Debug for PosterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PosterKey")
            .field("poster", &self.poster)
            .field("server", &self.server.as_str())
            .field("credential", &"[REDACTED]")
            .field("device", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl PosterKey {
    /// `poster`'s key on `server`, its passkey `credential` on `device`.
    /// Refused when `server` can't hold a passkey ([`RpId::of`])
    pub fn new(
        poster: AgentId,
        credential: PasskeyCredentialId,
        server: Url,
        device: Arc<dyn SecurityKey>,
    ) -> Result<Self, RpIdError> {
        let rp_id = RpId::of(&server)?;
        Ok(Self {
            poster,
            credential,
            server,
            rp_id,
            device,
            lock: futures::lock::Mutex::new(()),
            lock_file: None,
            window: std::sync::Mutex::new(None),
        })
    }

    /// Hold the lock file at `path` (made `0600`, never deleted) for each
    /// request, so another process with the same poster waits its turn.
    /// After [`TURN_NOTICE`] of waiting `prompt` is told
    /// ([`PosterPrompt::waiting_for_turn`]); after [`TURN_DEADLINE`] the
    /// request is refused ([`Error::PosterBusy`]), sending nothing
    ///
    /// [`Error::PosterBusy`]: crate::client::Error::PosterBusy
    pub fn with_lock_file(
        mut self,
        path: impl Into<PathBuf>,
        prompt: Arc<dyn PosterPrompt>,
    ) -> Self {
        self.lock_file = Some((path.into(), prompt));
        self
    }

    pub fn poster(&self) -> AgentId {
        self.poster
    }

    pub fn credential(&self) -> &PasskeyCredentialId {
        &self.credential
    }

    /// The site the passkey is for
    pub fn server(&self) -> &Url {
        &self.server
    }

    pub fn rp_id(&self) -> &RpId {
        &self.rp_id
    }

    pub fn device(&self) -> &dyn SecurityKey {
        &*self.device
    }

    /// The window the last open opened, as the server answered it and when:
    /// for a caller to keep, and give a later process
    /// ([`Self::restore_window`])
    pub fn window(&self) -> Option<KnownWindow> {
        *self.window.lock().expect("the window's lock")
    }

    /// Take `window` as the last one opened, as a new process does with what
    /// an earlier one kept ([`Self::window`]), so a request after its end
    /// opens a new one first: the PIN and two touches for a write, not
    /// three.
    ///
    /// It is trusted as given, and only for that decision: the server
    /// decides every request. A wrong one costs at most an extra open (a
    /// window it says lapsed that hadn't) or an extra `check_needed` and
    /// open (one it says open that had ended), never a wrong request
    pub fn restore_window(&self, window: KnownWindow) {
        *self.window.lock().expect("the window's lock") = Some(window);
    }

    pub(crate) fn set_window(&self, status: Option<CheckWindowStatus>) {
        *self.window.lock().expect("the window's lock") =
            status.map(|status| KnownWindow {
                status,
                received_at: Utc::now(),
            });
    }

    /// The last window opened has passed its absolute end
    /// ([`KnownWindow::lapsed`])
    pub(crate) fn window_lapsed(&self) -> bool {
        self.window().is_some_and(|w| w.lapsed(Utc::now()))
    }

    /// Wait for this poster's turn, in this process and across processes
    pub(crate) async fn hold(&self) -> Result<PosterTurn<'_>, TurnRefused> {
        let guard = self.lock.lock().await;
        let file = match &self.lock_file {
            None => None,
            Some((path, prompt)) => Some(lock_file(path, &**prompt).await?),
        };
        Ok(PosterTurn {
            _guard: guard,
            _file: file,
        })
    }

    /// Where its lock file is, if it has one
    pub fn lock_file(&self) -> Option<&Path> {
        self.lock_file.as_ref().map(|(path, _)| path.as_path())
    }
}

/// A poster's turn: its lock, and its lock file locked. Both let go when
/// dropped
pub(crate) struct PosterTurn<'a> {
    _guard: futures::lock::MutexGuard<'a, ()>,
    _file: Option<std::fs::File>,
}

/// How often a lock file held by another process is tried again
const LOCK_RETRY: Duration = Duration::from_millis(50);

/// How long a request waits for another process's turn before the person
/// is told it waits
#[cfg(not(test))]
pub const TURN_NOTICE: Duration = Duration::from_secs(1);
#[cfg(test)]
pub const TURN_NOTICE: Duration = Duration::from_millis(100);

/// How long a request waits for another process's turn before it is
/// refused. A turn can last as long as a person takes over a PIN prompt or
/// a touch in another terminal; five minutes is past any that is being
/// answered
#[cfg(not(test))]
pub const TURN_DEADLINE: Duration = Duration::from_secs(300);
#[cfg(test)]
pub const TURN_DEADLINE: Duration = Duration::from_millis(600);

/// `path` opened (made `0600` if new) and exclusively locked, waiting while
/// another process holds it: `prompt` told after [`TURN_NOTICE`], refused
/// after [`TURN_DEADLINE`]
async fn lock_file(
    path: &Path,
    prompt: &dyn PosterPrompt,
) -> Result<std::fs::File, TurnRefused> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(TurnRefused::Io)?;
    let started = tokio::time::Instant::now();
    let mut told = false;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                let waited = started.elapsed();
                if waited >= TURN_DEADLINE {
                    return Err(TurnRefused::Busy);
                }
                if waited >= TURN_NOTICE && !told {
                    told = true;
                    prompt.waiting_for_turn(path);
                }
                tokio::time::sleep(LOCK_RETRY).await;
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(TurnRefused::Io(e));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    /// An RP ID is an https site's host, or loopback's over http, as the
    /// server's own relying party takes it
    #[test]
    fn an_rp_id_is_an_https_sites_host() {
        let ok = |s: &str| RpId::of(&url(s)).map(|r| r.to_string());
        assert_eq!(
            ok("https://Subliminal.Technology/agora").unwrap(),
            "subliminal.technology"
        );
        assert_eq!(ok("http://localhost:8080/").unwrap(), "localhost");
        assert_eq!(ok("http://127.0.0.1:3000/").unwrap(), "127.0.0.1");
        assert!(matches!(
            RpId::of(&url("http://subliminal.technology/")),
            Err(RpIdError::NotHttps(_))
        ));
        assert!(matches!(
            RpId::of(&url("https://10.0.0.1/")),
            Err(RpIdError::IpAddress(_))
        ));
        assert!(matches!(
            RpId::of(&url("https://[::1]/")),
            Err(RpIdError::IpAddress(_))
        ));
        assert!(matches!(
            RpId::of(&url("file:///tmp/x")),
            Err(RpIdError::NoHost(_))
        ));
    }

    /// Why the PIN is asked is said in words, an idle end among them
    #[test]
    fn why_the_pin_is_asked_in_words() {
        use crate::enums::CheckWindowEnd;
        assert_eq!(
            VerifyWhy::CheckNeeded(NoWindow::Ended {
                ended: CheckWindowEnd::Address
            })
            .to_string(),
            "the check window ended: a request came from another network"
        );
        assert_eq!(
            VerifyWhy::Lapsed.to_string(),
            "the check window has reached its end"
        );
    }

    /// A verification is read back only as the type it holds
    #[test]
    fn a_verification_is_opaque() {
        let v = Verification::new(7u32);
        assert_eq!(v.downcast::<u32>().as_deref(), Some(&7));
        assert!(v.downcast::<u64>().is_none());
        assert_eq!(format!("{v:?}"), "Verification([REDACTED])");
    }
}
