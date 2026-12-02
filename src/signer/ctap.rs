//! A FIDO2 security key over USB HID, through `ctap-ask` (feature
//! `security-key`): [`CtapSecurityKey`].
//!
//! - The device is opened afresh for every call: a shell session outlives
//!   an unplug, and a key plugged back in has a new channel.
//! - Each call runs in [`tokio::task::spawn_blocking`], the PIN token moved
//!   in. `ctap-ask` has no cancel, so a dropped future leaves the blocking
//!   call waiting for the key's own timeout (a touch's is about 30 s on a
//!   YubiKey); nothing else is affected.
//! - The PIN goes from the [`PosterPrompt`] to `pin_token` inside
//!   [`SecurityKey::verify`] and nowhere else: the trait's surface carries
//!   a [`Verification`] holding the token. The retries are read first, and
//!   the PIN is not asked for, or sent, when fewer than
//!   [`ctap_ask::Authenticator::DEFAULT_PIN_RETRY_FLOOR`] are left.
//! - "Touch the key" is said once per wait
//!   ([`PosterPrompt::touch_needed`]), when the key first reports that it
//!   waits for one.
//!
//! What only a key can show (agora `docs/plan-a3-poster-cli.md`, section
//! 4) is listed in that plan for a person to run.

use std::sync::Arc;

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use super::{
    FoundCredential, PosterPrompt, RpId, SecurityKey, SecurityKeyError,
    Verification, VerifyWhy,
};
use crate::ids::PasskeyCredentialId;
use crate::requests::{AuthenticatorData, PasskeySignature};

/// A security key plugged in over USB, asked through `ctap-ask`
pub struct CtapSecurityKey {
    prompt: Arc<dyn PosterPrompt>,
    /// The device chosen, by its path ([`KeyInfo::path`]); the one plugged
    /// in when `None`
    path: Option<DevicePath>,
}

impl std::fmt::Debug for CtapSecurityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtapSecurityKey")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// A security key plugged in, for `agora login` to list
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// Where the system has it (on Linux, a `/dev/hidraw*` node)
    pub path: DevicePath,
    pub manufacturer: String,
    pub product: String,
}

/// Where the system has a security key (on Linux, a `/dev/hidraw*` node):
/// what picks one when several are plugged in
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DevicePath(String);

impl DevicePath {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for DevicePath {
    fn from(path: String) -> Self {
        Self(path)
    }
}

impl std::fmt::Display for DevicePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a [`CtapSecurityKey`]'s [`Verification`] holds: the PIN token, and
/// the key and site it was taken for, so it is used for no other
struct CtapToken {
    token: ctap_ask::PinToken,
    device: Option<DevicePath>,
    rp_id: RpId,
}

impl CtapSecurityKey {
    /// The one key plugged in, asking `prompt` for the PIN and to touch it
    pub fn new(prompt: Arc<dyn PosterPrompt>) -> Self {
        Self { prompt, path: None }
    }

    /// The key at `path` ([`KeyInfo::path`]), when several are plugged in
    pub fn at(mut self, path: DevicePath) -> Self {
        self.path = Some(path);
        self
    }

    /// The keys plugged in now
    pub async fn keys() -> Result<Vec<KeyInfo>, SecurityKeyError> {
        blocking(|| {
            Ok(ctap_ask::devices()
                .map_err(|e| from_ctap(e, None))?
                .into_iter()
                .map(|d| KeyInfo {
                    path: DevicePath(d.path()),
                    manufacturer: d.manufacturer().to_owned(),
                    product: d.product().to_owned(),
                })
                .collect())
        })
        .await
    }
}

/// `call` on a blocking thread
async fn blocking<T: Send + 'static>(
    call: impl FnOnce() -> Result<T, SecurityKeyError> + Send + 'static,
) -> Result<T, SecurityKeyError> {
    tokio::task::spawn_blocking(call).await.map_err(|e| {
        SecurityKeyError::Device(format!(
            "the call to the security key did not finish: {e}"
        ))
    })?
}

/// The key at `path`, or the one plugged in, opened
fn open(
    path: Option<&DevicePath>,
) -> Result<ctap_ask::Authenticator, SecurityKeyError> {
    let opened = match path {
        None => ctap_ask::open_only(),
        Some(path) => match ctap_ask::devices()
            .map_err(|e| from_ctap(e, None))?
            .into_iter()
            .find(|d| d.path() == path.as_str())
        {
            Some(device) => device.open(),
            None => Err(ctap_ask::Error::NoDevice),
        },
    };
    opened.map_err(|e| from_ctap(e, None))
}

/// What a person at the key is told on this platform when none is found
const fn no_key_hint() -> &'static str {
    if cfg!(target_os = "linux") {
        "Plug one in. If one is plugged in, this user may not be allowed to \
         open it: add FIDO's usual udev rule (`TAG+=\"uaccess\"` for the key), \
         then unplug and replug it. Never run this as root"
    } else if cfg!(target_os = "macos") {
        "Plug one in, and quit anything else using it (a browser asking for \
         a passkey)"
    } else {
        "Plug one in. On Windows the command line can't use one yet"
    }
}

/// `e` in words a person can act on
fn from_ctap(e: ctap_ask::Error, rp_id: Option<&RpId>) -> SecurityKeyError {
    use ctap_ask::Error as E;
    match e {
        E::NoDevice => SecurityKeyError::NoKey {
            hint: no_key_hint(),
        },
        E::MultipleDevices(n) => SecurityKeyError::SeveralKeys(n),
        E::PermissionDenied { path } => {
            SecurityKeyError::PermissionDenied { path: path.into() }
        }
        E::NoCredentials { .. } => match rp_id {
            Some(rp_id) => SecurityKeyError::NoCredential {
                rp_id: rp_id.clone(),
            },
            None => SecurityKeyError::Device(e.to_string()),
        },
        E::PinInvalid { retries, .. } => SecurityKeyError::WrongPin {
            retries_left: retries,
        },
        E::PinBlocked { .. } => SecurityKeyError::PinBlocked,
        E::PinAuthBlocked { .. } => SecurityKeyError::ReplugNeeded,
        E::PinRetriesLow { retries, .. } => SecurityKeyError::FewRetries {
            retries_left: retries,
        },
        E::PinNotSet { .. } => SecurityKeyError::NoPinSet,
        E::UserPresence { .. } => SecurityKeyError::NotTouched,
        other => SecurityKeyError::Device(other.to_string()),
    }
}

/// The token in `verified`, if it is this adapter's
impl CtapSecurityKey {
    /// The token in `verified`, if this adapter took it from this key for
    /// `rp_id`
    fn token(
        &self,
        verified: &Verification,
        rp_id: &RpId,
    ) -> Result<Arc<CtapToken>, SecurityKeyError> {
        verified
            .downcast::<CtapToken>()
            .filter(|t| self.took(t.device.as_ref(), &t.rp_id, rp_id))
            .ok_or(SecurityKeyError::OtherVerification)
    }

    /// A token taken on `device` for `taken_for` is for this key and
    /// `rp_id`
    fn took(
        &self,
        device: Option<&DevicePath>,
        taken_for: &RpId,
        rp_id: &RpId,
    ) -> bool {
        device == self.path.as_ref() && taken_for == rp_id
    }
}

/// The PIN in its NFC form, as CTAP hashes it, built in a buffer reserved
/// for the longest NFC can make (three times the bytes) so it never moves
/// and leaves no copy behind
fn nfc_pin(pin: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(pin.len() * 3));
    let reserved = out.capacity();
    for c in pin.nfc() {
        out.push(c);
    }
    assert_eq!(out.capacity(), reserved, "the PIN's NFC copy moved");
    out
}

/// An assertion's parts as Agora's wire types
fn parts(
    assertion: &ctap_ask::Assertion,
) -> Result<(AuthenticatorData, PasskeySignature), SecurityKeyError> {
    let data = AuthenticatorData::try_from(
        assertion.authenticator_data.as_bytes().to_vec(),
    )
    .map_err(|e| {
        SecurityKeyError::Device(format!("authenticator data: {e}"))
    })?;
    let signature =
        PasskeySignature::try_from(assertion.signature.as_bytes().to_vec())
            .map_err(|e| SecurityKeyError::Device(format!("signature: {e}")))?;
    Ok((data, signature))
}

#[async_trait::async_trait]
impl SecurityKey for CtapSecurityKey {
    async fn get_assertion(
        &self,
        rp_id: &RpId,
        credential: &PasskeyCredentialId,
        preimage: &[u8],
        presence: bool,
        verified: Option<&Verification>,
    ) -> Result<(AuthenticatorData, PasskeySignature), SecurityKeyError> {
        let token = verified.map(|v| self.token(v, rp_id)).transpose()?;
        let (prompt, path, rp_id) =
            (self.prompt.clone(), self.path.clone(), rp_id.clone());
        let (credential, preimage) =
            (credential.as_bytes().to_vec(), preimage.to_vec());
        blocking(move || {
            let mut key = open(path.as_ref())?;
            // The preimage itself, not its hash: a platform API hashes it
            let mut request = ctap_ask::AssertionRequest::new(
                rp_id.as_str(),
                ctap_ask::ClientData::Raw(preimage),
            )
            .allow_credential(credential.clone())
            .user_presence(presence);
            if let Some(token) = &token {
                request = request.pin_token(&token.token);
            }
            let mut told = false;
            let assertion = key
                .get_assertion_with(&request, |status| {
                    if status == ctap_ask::Keepalive::UserPresenceNeeded
                        && !told
                    {
                        told = true;
                        prompt.touch_needed();
                    }
                })
                .map_err(|e| from_ctap(e, Some(&rp_id)))?;
            // With one credential allowed a key may leave it out; one it
            // names must be ours
            if let Some(id) = &assertion.credential_id
                && id.as_bytes() != credential.as_slice()
            {
                return Err(SecurityKeyError::Device(
                    "the key answered with another passkey than the one asked for"
                        .into(),
                ));
            }
            parts(&assertion)
        })
        .await
    }

    async fn verify(
        &self,
        rp_id: &RpId,
        why: VerifyWhy,
    ) -> Result<Verification, SecurityKeyError> {
        let path = self.path.clone();
        let retries = blocking(move || {
            open(path.as_ref())?
                .pin_retries()
                .map_err(|e| from_ctap(e, None))
        })
        .await?;
        if retries.power_cycle_required {
            return Err(SecurityKeyError::ReplugNeeded);
        }
        if retries.retries == 0 {
            return Err(SecurityKeyError::PinBlocked);
        }
        if retries.retries < ctap_ask::Authenticator::DEFAULT_PIN_RETRY_FLOOR {
            return Err(SecurityKeyError::FewRetries {
                retries_left: retries.retries,
            });
        }
        let pin = self
            .prompt
            .pin(why, Some(retries.retries))
            .await
            .ok_or(SecurityKeyError::NoPin)?;
        // CTAP hashes the PIN's NFC form
        let pin = ctap_ask::Pin::from_nfc(nfc_pin(pin.expose()))
            .map_err(|e| SecurityKeyError::Device(e.to_string()))?;
        let (path, rp_id) = (self.path.clone(), rp_id.clone());
        blocking(move || {
            let token = open(path.as_ref())?
                .pin_token(&pin, rp_id.as_str())
                .map_err(|e| from_ctap(e, Some(&rp_id)))?;
            Ok(Verification::new(CtapToken {
                token,
                device: path,
                rp_id,
            }))
        })
        .await
    }

    async fn discover(
        &self,
        rp_id: &RpId,
        verified: &Verification,
    ) -> Result<Vec<FoundCredential>, SecurityKeyError> {
        let token = self.token(verified, rp_id)?;
        let (path, rp_id) = (self.path.clone(), rp_id.clone());
        blocking(move || {
            let mut key = open(path.as_ref())?;
            // No allow list: every passkey for the site answers, with the
            // PIN's token so protected ones do too. No touch
            let request = ctap_ask::AssertionRequest::new(
                rp_id.as_str(),
                ctap_ask::ClientData::Raw(
                    crate::signing::poster_cli::DISCOVER_CONTEXT.to_vec(),
                ),
            )
            .user_presence(false)
            .pin_token(&token.token);
            let first = match key.get_assertion(&request) {
                Ok(first) => first,
                Err(ctap_ask::Error::NoCredentials { .. }) => {
                    return Ok(Vec::new());
                }
                Err(e) => return Err(from_ctap(e, Some(&rp_id))),
            };
            let more = first.number_of_credentials.unwrap_or(1).max(1) - 1;
            let mut all = vec![first];
            for _ in 0..more {
                all.push(
                    key.get_next_assertion()
                        .map_err(|e| from_ctap(e, Some(&rp_id)))?,
                );
            }
            all.iter()
                .map(|a| {
                    let id = a.credential_id.as_ref().ok_or_else(|| {
                        SecurityKeyError::Device(
                            "the key listed a passkey without its id".into(),
                        )
                    })?;
                    let credential =
                        PasskeyCredentialId::try_from(id.as_bytes().to_vec())
                            .map_err(|e| {
                            SecurityKeyError::Device(format!(
                                "a passkey's id: {e}"
                            ))
                        })?;
                    let user = a.user.as_ref();
                    Ok(FoundCredential {
                        credential,
                        user_name: user.and_then(|u| u.name.clone()),
                        user_display_name: user
                            .and_then(|u| u.display_name.clone()),
                    })
                })
                .collect()
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each error a person can act on is said in words that say how
    #[test]
    fn errors_say_what_to_do() {
        let rp =
            RpId::of(&url::Url::parse("https://example.org").unwrap()).unwrap();
        let no_key = from_ctap(ctap_ask::Error::NoDevice, None);
        assert!(matches!(no_key, SecurityKeyError::NoKey { .. }));
        if cfg!(target_os = "linux") {
            assert!(no_key.to_string().contains("udev"), "{no_key}");
        }
        let denied = from_ctap(
            ctap_ask::Error::PermissionDenied {
                path: "/dev/hidraw3".into(),
            },
            None,
        );
        assert!(denied.to_string().contains("/dev/hidraw3"), "{denied}");
        assert!(denied.to_string().contains("uaccess"), "{denied}");
        assert!(denied.to_string().contains("Never run this as root"));
        assert!(matches!(
            from_ctap(ctap_ask::Error::MultipleDevices(2), Some(&rp)),
            SecurityKeyError::SeveralKeys(2)
        ));
        assert!(matches!(
            from_ctap(
                ctap_ask::Error::PinRetriesLow {
                    retries: 2,
                    floor: 3
                },
                None
            ),
            SecurityKeyError::FewRetries { retries_left: 2 }
        ));
        assert!(matches!(
            from_ctap(ctap_ask::Error::PinBlocked { status: None }, None),
            SecurityKeyError::PinBlocked
        ));
        assert!(matches!(
            from_ctap(ctap_ask::Error::PinAuthBlocked { status: None }, None),
            SecurityKeyError::ReplugNeeded
        ));
        assert!(matches!(
            from_ctap(ctap_ask::Error::PinNotSet { status: None }, None),
            SecurityKeyError::NoPinSet
        ));
        // Anything else keeps ctap-ask's words
        let other = from_ctap(ctap_ask::Error::Timeout, None);
        assert_eq!(
            other.to_string(),
            "security key: timed out waiting for the authenticator"
        );
    }

    /// A verification from another device is refused before any key is
    /// opened, and the adapter prints no token
    #[tokio::test]
    async fn another_devices_verification_is_refused_first() {
        struct Silent;
        #[async_trait::async_trait]
        impl PosterPrompt for Silent {
            async fn pin(
                &self,
                _: VerifyWhy,
                _: Option<u32>,
            ) -> Option<super::super::Pin> {
                None
            }
            fn touch_needed(&self) {}
            fn waiting_for_turn(&self, _: &std::path::Path) {}
        }
        let key = CtapSecurityKey::new(Arc::new(Silent))
            .at(DevicePath::from("/dev/null".to_owned()));
        let rp =
            RpId::of(&url::Url::parse("https://example.org").unwrap()).unwrap();
        let credential = PasskeyCredentialId::try_from(vec![1; 16]).unwrap();
        let other = Verification::new(7u8);
        let e = key
            .get_assertion(&rp, &credential, b"x", true, Some(&other))
            .await
            .unwrap_err();
        assert!(matches!(e, SecurityKeyError::OtherVerification), "{e:?}");
        let e = key.discover(&rp, &other).await.unwrap_err();
        assert!(matches!(e, SecurityKeyError::OtherVerification), "{e:?}");
        assert!(!format!("{key:?}").contains("prompt"));
    }

    /// A token is for the key and site it was taken for: another path, no
    /// path where one was chosen, or another RP ID is another's
    #[test]
    fn a_token_is_for_its_key_and_site() {
        struct Silent;
        #[async_trait::async_trait]
        impl PosterPrompt for Silent {
            async fn pin(
                &self,
                _: VerifyWhy,
                _: Option<u32>,
            ) -> Option<super::super::Pin> {
                None
            }
            fn touch_needed(&self) {}
            fn waiting_for_turn(&self, _: &std::path::Path) {}
        }
        let rp = |h: &str| {
            RpId::of(&url::Url::parse(&format!("https://{h}")).unwrap())
                .unwrap()
        };
        let path = |p: &str| DevicePath::from(p.to_owned());
        let one = CtapSecurityKey::new(Arc::new(Silent));
        let chosen =
            CtapSecurityKey::new(Arc::new(Silent)).at(path("/dev/hidraw1"));
        let site = rp("subliminal.technology");
        assert!(one.took(None, &site, &site));
        assert!(!one.took(None, &rp("example.org"), &site));
        assert!(!one.took(Some(&path("/dev/hidraw1")), &site, &site));
        assert!(chosen.took(Some(&path("/dev/hidraw1")), &site, &site));
        assert!(!chosen.took(Some(&path("/dev/hidraw2")), &site, &site));
        assert!(!chosen.took(None, &site, &site));
    }

    /// The NFC copy of a PIN that grows under NFC (each U+FB2C is three
    /// bytes and becomes six) stays in the buffer reserved for it
    #[test]
    fn the_pins_nfc_copy_never_moves() {
        let pin = "\u{FB2C}".repeat(10);
        let nfc = nfc_pin(&pin);
        assert_eq!(nfc.len(), 60);
        assert_eq!(nfc.capacity(), pin.len() * 3);
        assert_eq!(nfc_pin("1234").as_str(), "1234");
        // Composed, it is NFC's: e + U+0301 is é
        assert_eq!(nfc_pin("caf\u{65}\u{301}").as_str(), "caf\u{e9}");
    }
}
