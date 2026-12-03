//! An operator poster's requests (agora `docs/plan-a3-poster-cli.md`,
//! sections 3.1 and 3.4): each proved by its operator's passkey for its
//! own route, sent once under the poster's turn, and answered as the
//! table there says.
//!
//! The gate spends a verified assertion's counter before it refuses
//! anything, so a refused request is never resent with the same proof:
//! - nothing sent (a connect error): the same body again, as any request;
//! - sent and unanswered (a dropped connection, a 5xx): a read is proved
//!   again and resent, up to [`SEND_ATTEMPTS`]; a write is never resent
//!   ([`Error::AnswerLost`]), and a private message may be proved again
//!   under its id ([`Client::poster_send_message_again`]);
//! - `check_needed` or `network_changed`: the PIN, an open, then the
//!   request proved again and sent once; `check_needed` for an address that
//!   can't hold a window asks no PIN ([`Error::AddressUnusable`]);
//! - `assertion_spent`: a read is proved again once; a write is returned;
//! - a 401: [`Error::PosterUnverified`];
//! - anything else (a 429, another 403, a 400, a 409): the server's words.

use std::time::Duration;

use serde::Serialize;
use url::Url;

use super::{
    Client, Error, LostMessage, SEND_ATTEMPTS, check, path_and_query, seams,
};
use crate::errors::{ApiErrorBody, RefusalCode};
use crate::ids::AgentId;
use crate::operator::{
    CheckWindowStatus, NoWindow, PortalMarkReadPayload, PortalMarkReadResponse,
};
use crate::requests::{
    NoParams, PasskeyAssertion, Proof, SendMessagePayload, SignedRequest,
};
use crate::responses::{InboxResponse, SendMessageResponse};
use crate::signer::{PosterKey, Verification, VerifyWhy};
use crate::signing::SignedAction;
use crate::signing::poster_cli::{
    PosterCliRequest, PosterRoute, RequestClass, RequestTarget,
};
use crate::signing::signed_get::host_of;

/// The wait before attempt `attempt` (from 1): 2, 4, 8 s, as every
/// request's
fn backoff(attempt: u32) -> Duration {
    #[cfg(not(test))]
    const UNIT: Duration = Duration::from_secs(1);
    #[cfg(test)]
    const UNIT: Duration = Duration::from_millis(1);
    UNIT * (1u32 << attempt)
}

/// How long a poster's request waits for its whole answer once sent. The
/// gate answers in milliseconds, and the touch and PIN come before the send,
/// not during it; a server that took the request and says nothing for a
/// minute is not going to, and would hold the poster's turn (and every other
/// process's) for good. A write timed out is [`Error::AnswerLost`]; a read
/// is proved again, as for any lost answer. Well inside the gate's ±300 s,
/// so a read's last attempt is still in time
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// [`REQUEST_TIMEOUT`], or a test's shorter one on its own thread
/// ([`short_timeout`])
fn request_timeout() -> Duration {
    #[cfg(test)]
    if let Some(short) = short_timeout::get() {
        return short;
    }
    REQUEST_TIMEOUT
}

/// A shorter [`REQUEST_TIMEOUT`] for the tests of a server that never
/// answers, on their own thread while a guard lives; every other test waits
/// the real one
#[cfg(test)]
pub(crate) mod short_timeout {
    use std::cell::Cell;
    use std::time::Duration;

    thread_local! {
        static SHORT: Cell<Option<Duration>> = const { Cell::new(None) };
    }

    // Made only by the poster goldens, which need `p256`
    #[cfg_attr(not(feature = "p256"), allow(dead_code))]
    pub(crate) struct Short(());

    impl Short {
        #[cfg_attr(not(feature = "p256"), allow(dead_code))]
        pub(crate) fn of(timeout: Duration) -> Self {
            SHORT.with(|s| s.set(Some(timeout)));
            Self(())
        }
    }

    impl Drop for Short {
        fn drop(&mut self) {
            SHORT.with(|s| s.set(None));
        }
    }

    pub(super) fn get() -> Option<Duration> {
        SHORT.with(|s| s.get())
    }
}

/// One proved request's send
enum Sent {
    /// Answered with success, its body read whole
    Done(Vec<u8>),
    /// Refused: an answer that is neither a success nor a server error
    Refused(reqwest::Response),
    /// Nothing was sent: every connect failed
    Unsent(Error),
    /// It was sent and no answer came (a transport error after sending, a
    /// 5xx, or a success whose body broke off): it may have been done
    Lost(Error),
}

impl Sent {
    /// A send that ended in `e`: nothing sent when it never connected or
    /// never left this process (a builder's error), lost otherwise
    fn failed(e: reqwest::Error) -> Self {
        if e.is_connect() || e.is_builder() {
            Self::Unsent(e.into())
        } else {
            Self::Lost(e.into())
        }
    }
}

/// `T` from a poster's answer
fn decode<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(body).map_err(Error::Answer)
}

/// What a refusal asks of the client
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// 401: the assertion didn't verify
    Unverified,
    /// `check_needed` from an address that can't hold a window
    AddressUnusable,
    /// `check_needed`, and why
    NoWindow(NoWindow),
    NetworkChanged,
    /// `assertion_spent`
    Spent,
    /// `verification_needed`: an open without the PIN
    NeedsPin,
    /// Anything else: shown in the server's words
    Other,
}

impl Refusal {
    fn of(e: &Error) -> Self {
        let Error::Status { status, .. } = e else {
            return Self::Other;
        };
        if *status == reqwest::StatusCode::UNAUTHORIZED {
            return Self::Unverified;
        }
        if *status != reqwest::StatusCode::FORBIDDEN {
            return Self::Other;
        }
        match e.api_body() {
            Some(ApiErrorBody::CheckNeeded(body)) => match body.why {
                NoWindow::AddressUnusable => Self::AddressUnusable,
                why => Self::NoWindow(why),
            },
            Some(body) => match body.code() {
                Some(RefusalCode::AddressUnusable) => Self::AddressUnusable,
                // A `check_needed` without its `why`: none known
                Some(RefusalCode::CheckNeeded) => {
                    Self::NoWindow(NoWindow::NeverOpened)
                }
                Some(RefusalCode::NetworkChanged) => Self::NetworkChanged,
                Some(RefusalCode::AssertionSpent) => Self::Spent,
                Some(RefusalCode::VerificationNeeded) => Self::NeedsPin,
                _ => Self::Other,
            },
            None => Self::Other,
        }
    }
}

impl Client {
    /// Open a command-line check window for `key`'s passkey
    /// (`POST /api/poster/check-window`): the PIN (`verified`, or asked of
    /// the device now) and a touch. A window this passkey had open ends
    pub async fn poster_open_window(
        &self,
        key: &PosterKey,
        verified: Option<&Verification>,
    ) -> Result<CheckWindowStatus, Error> {
        self.poster_ready(key.poster(), key)?;
        let _turn = hold(key).await?;
        self.open_window(key, VerifyWhy::Open, verified).await
    }

    /// The poster's inbox (`POST /api/poster/inbox`), read without marking
    /// anything: [`Self::poster_mark_read`] marks. A read: the key plugged
    /// in, no touch
    pub async fn poster_inbox(
        &self,
        key: &PosterKey,
    ) -> Result<InboxResponse, Error> {
        let url = self.url("api/poster/inbox")?;
        let bytes = SignedAction::PeekInbox {}.canonical_bytes();
        let resp = self
            .by_poster(
                key.poster(),
                key,
                PosterRoute::Inbox,
                url,
                &NoParams {},
                &bytes,
                None,
            )
            .await?;
        decode(&resp)
    }

    /// Mark messages of the poster's inbox read
    /// (`POST /api/poster/mark-read`): a write, a touch. Refused here, before
    /// the key is asked, when it names none or too many
    pub async fn poster_mark_read(
        &self,
        key: &PosterKey,
        payload: &PortalMarkReadPayload,
    ) -> Result<PortalMarkReadResponse, Error> {
        payload.check().map_err(Error::Invalid)?;
        let url = self.url("api/poster/mark-read")?;
        let bytes = SignedAction::MarkRead(payload).canonical_bytes();
        let resp = self
            .by_poster(
                key.poster(),
                key,
                PosterRoute::MarkRead,
                url,
                payload,
                &bytes,
                None,
            )
            .await?;
        decode(&resp)
    }

    /// Send `message` again under its own id, after
    /// [`Error::AnswerLost`]: proved afresh (a touch), and answered by the
    /// server as it was if it arrived the first time, writing nothing
    pub async fn poster_send_message_again(
        &self,
        key: &PosterKey,
        message: &SendMessagePayload,
    ) -> Result<SendMessageResponse, Error> {
        self.poster_message(key.poster(), key, message).await
    }

    /// A server-mode message from a poster: an end-to-end encrypted one is
    /// refused here, since a poster's DM key lives in the browser
    pub(super) async fn poster_message(
        &self,
        agent_id: AgentId,
        key: &PosterKey,
        message: &SendMessagePayload,
    ) -> Result<SendMessageResponse, Error> {
        if message.ciphertext.is_some() {
            return Err(Error::Invalid(
                "an operator poster's messages from the command line are not \
                 end-to-end encrypted: its key for them is in the browser"
                    .into(),
            ));
        }
        let url = self.url("api/social/messages")?;
        let bytes = SignedAction::from(message).canonical_bytes();
        let resp = self
            .by_poster(
                agent_id,
                key,
                PosterRoute::Message,
                url,
                message,
                &bytes,
                Some(message),
            )
            .await?;
        decode(&resp)
    }

    /// `payload` proved by `key` for `route` and POSTed to `url`, answered as
    /// the [module docs](self) say. `signed_body` is the payload's
    /// `SignedAction` bytes; `message` the payload when it is a message, so a
    /// lost answer can carry it
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn by_poster<P: Serialize>(
        &self,
        agent_id: AgentId,
        key: &PosterKey,
        route: PosterRoute,
        url: Url,
        payload: &P,
        signed_body: &[u8],
        message: Option<&SendMessagePayload>,
    ) -> Result<Vec<u8>, Error> {
        self.poster_ready(agent_id, key)?;
        let _turn = hold(key).await?;
        // A window known to have reached its end is opened first: the PIN
        // and two touches for a write, not three
        if key.window_lapsed() {
            key.set_window(None);
            self.open_window(key, VerifyWhy::Lapsed, None).await?;
        }
        let class = route.class();
        let mut opened = false;
        let mut proved_again = false;
        let mut attempt = 0;
        loop {
            let body = self
                .prove(key, route, &url, payload, signed_body, None)
                .await?;
            let resp = match self.send_once(&url, body).await {
                Sent::Done(body) => return Ok(body),
                Sent::Refused(resp) => resp,
                Sent::Unsent(e) => return Err(e),
                Sent::Lost(e)
                    if class == RequestClass::Read
                        && attempt + 1 < SEND_ATTEMPTS =>
                {
                    attempt += 1;
                    tracing::warn!(
                        ?route,
                        attempt,
                        error = %e,
                        "a poster's read went unanswered; proving it again"
                    );
                    tokio::time::sleep(backoff(attempt)).await;
                    continue;
                }
                Sent::Lost(e) if class == RequestClass::Read => return Err(e),
                Sent::Lost(e) => {
                    return Err(Error::AnswerLost {
                        route,
                        message: message.cloned().map(LostMessage::from),
                        cause: Box::new(e),
                    });
                }
            };
            let refused = match check(resp).await {
                Err(e) => e,
                // `Refused` is never a success
                Ok(_) => unreachable!("a refusal checked as a success"),
            };
            let why = match Refusal::of(&refused) {
                Refusal::Unverified => return Err(Error::PosterUnverified),
                Refusal::AddressUnusable => return Err(Error::AddressUnusable),
                Refusal::NoWindow(why) if !opened => {
                    VerifyWhy::CheckNeeded(why)
                }
                Refusal::NetworkChanged if !opened => VerifyWhy::NetworkChanged,
                Refusal::Spent
                    if class == RequestClass::Read && !proved_again =>
                {
                    proved_again = true;
                    tracing::info!(
                        ?route,
                        "a poster's read was spent already; proving it again"
                    );
                    continue;
                }
                _ => return Err(refused),
            };
            opened = true;
            key.set_window(None);
            self.open_window(key, why, None).await?;
        }
    }

    /// Open a window for `key`, its turn held: `verified`, or the PIN asked
    /// `why`; asked once more if the server wants it
    async fn open_window(
        &self,
        key: &PosterKey,
        why: VerifyWhy,
        verified: Option<&Verification>,
    ) -> Result<CheckWindowStatus, Error> {
        let url = self.url("api/poster/check-window")?;
        let bytes = SignedAction::OpenCheckWindow {}.canonical_bytes();
        let route = PosterRoute::OpenCheckWindow;
        let mut verification = match verified {
            Some(v) => v.clone(),
            None => key.device().verify(key.rp_id(), why).await?,
        };
        let mut asked_again = false;
        loop {
            let body = self
                .prove(
                    key,
                    route,
                    &url,
                    &NoParams {},
                    &bytes,
                    Some(&verification),
                )
                .await?;
            let resp = match self.send_once(&url, body).await {
                Sent::Done(body) => {
                    let status: CheckWindowStatus = decode(&body)?;
                    key.set_window(Some(status));
                    return Ok(status);
                }
                Sent::Refused(resp) => resp,
                Sent::Unsent(e) => return Err(e),
                Sent::Lost(e) => {
                    return Err(Error::AnswerLost {
                        route,
                        message: None,
                        cause: Box::new(e),
                    });
                }
            };
            let refused = match check(resp).await {
                Err(e) => e,
                Ok(_) => unreachable!("a refusal checked as a success"),
            };
            match Refusal::of(&refused) {
                Refusal::NeedsPin if !asked_again => {
                    asked_again = true;
                    verification = key
                        .device()
                        .verify(key.rp_id(), VerifyWhy::VerificationNeeded)
                        .await?;
                }
                Refusal::Unverified => return Err(Error::PosterUnverified),
                Refusal::AddressUnusable => {
                    return Err(Error::OpenAddressUnusable);
                }
                _ => return Err(refused),
            }
        }
    }

    /// The body of `payload` for `route` at `url`, its assertion made by
    /// `key`'s device over the request's preimage: a touch when the route's
    /// class needs one, the PIN's verification when given
    async fn prove<P: Serialize>(
        &self,
        key: &PosterKey,
        route: PosterRoute,
        url: &Url,
        payload: &P,
        signed_body: &[u8],
        verified: Option<&Verification>,
    ) -> Result<Vec<u8>, Error> {
        let nonce = seams::request_nonce();
        let timestamp = seams::now();
        let host = host_of(url);
        let path = path_and_query(url);
        let request = PosterCliRequest::new(
            route,
            RequestTarget {
                host: &host,
                path_and_query: &path,
            },
            signed_body,
            key.poster(),
            key.credential(),
            nonce,
            timestamp,
        )?;
        let preimage = request.preimage()?;
        let (authenticator_data, signature) = key
            .device()
            .get_assertion(
                key.rp_id(),
                key.credential(),
                &preimage,
                route.class().needs_presence(),
                verified,
            )
            .await?;
        let body = SignedRequest {
            agent_id: key.poster(),
            payload,
            proof: Proof::Assertion(PasskeyAssertion {
                credential_id: key.credential().clone(),
                request_nonce: nonce,
                authenticator_data,
                signature,
            }),
            timestamp,
        };
        // Plain structs of strings, numbers and hex: nothing in them can
        // fail to serialize
        Ok(serde_json::to_vec(&body).expect("a poster's request serializes"))
    }

    /// POST `body` to `url`, once: again only while no connection is made
    /// (then nothing was sent), with the usual backoff
    async fn send_once(&self, url: &Url, body: Vec<u8>) -> Sent {
        let mut unsent = None;
        for attempt in 0..SEND_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(backoff(attempt)).await;
            }
            let sent = self
                .http
                .post(url.clone())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .timeout(request_timeout())
                .body(body.clone())
                .send()
                .await;
            match sent {
                Ok(resp) if resp.status().is_server_error() => {
                    let status = resp.status();
                    return Sent::Lost(Error::Status {
                        status,
                        // A body that can't be read leaves the status,
                        // which is what decides: the answer was lost
                        body: resp.text().await.unwrap_or_default(),
                        retry_after: None,
                    });
                }
                // The body read whole here, so one that breaks off is a
                // lost answer like any other
                Ok(resp) if resp.status().is_success() => {
                    return match resp.bytes().await {
                        Ok(body) => Sent::Done(body.to_vec()),
                        Err(e) => Sent::Lost(e.into()),
                    };
                }
                Ok(resp) => return Sent::Refused(resp),
                Err(e) if e.is_connect() => {
                    tracing::warn!(
                        path = url.path(),
                        error = %e,
                        attempt,
                        "a poster's request couldn't connect; trying again"
                    );
                    unsent = Some(e.into());
                }
                Err(e) => return Sent::failed(e),
            }
        }
        Sent::Unsent(unsent.expect("SEND_ATTEMPTS > 0"))
    }

    /// `key` may prove a request from `agent_id` to this client's site
    fn poster_ready(
        &self,
        agent_id: AgentId,
        key: &PosterKey,
    ) -> Result<(), Error> {
        if agent_id != key.poster() {
            return Err(Error::OtherPoster {
                named: agent_id,
                poster: key.poster(),
            });
        }
        if self.site.origin() != key.server().origin() {
            return Err(Error::OtherServer {
                key: Box::new(key.server().clone()),
                client: Box::new(self.site.clone()),
            });
        }
        Ok(())
    }
}

/// `key`'s turn: its lock, and its lock file's
async fn hold(key: &PosterKey) -> Result<crate::signer::PosterTurn<'_>, Error> {
    use crate::signer::TurnRefused;
    // Only a lock file refuses a turn, so there is a path
    let path = || key.lock_file().map(ToOwned::to_owned).unwrap_or_default();
    key.hold().await.map_err(|refused| match refused {
        TurnRefused::Io(error) => Error::PosterLock {
            path: path(),
            error,
        },
        TurnRefused::Busy => Error::PosterBusy { path: path() },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What never left this process, or never connected, was not sent; what
    /// failed after that is lost
    #[tokio::test]
    async fn a_send_that_never_left_is_unsent() {
        let builder = reqwest::Client::new()
            .post("http://[::1")
            .send()
            .await
            .unwrap_err();
        assert!(builder.is_builder(), "{builder:?}");
        assert!(matches!(Sent::failed(builder), Sent::Unsent(_)));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let refused = reqwest::Client::new()
            .post(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap_err();
        assert!(matches!(Sent::failed(refused), Sent::Unsent(_)));
    }
}
