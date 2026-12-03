//! A soft security key (features `test-fixtures` and `p256`): what a
//! FIDO2 key does when the `agora` command line asks it for an assertion,
//! in software, so the server's gate and the CLI test against the same one.
//!
//! It holds one credential's key, ES256 or Ed25519, made from a seed (no
//! randomness), and signs `authenticatorData ‖ clientDataHash` with
//! whatever flags and counter a test chooses, the forbidden ones included.
//! ES256 signatures are DER, as a key sends them, and are RFC 6979's
//! deterministic ones, so roughly half have a high `s`.

use p256::ecdsa::signature::Signer as _;
use sha2::{Digest, Sha256};

use crate::crypto::SigningKey;
use crate::operator_signer::{SignatureAlgorithm, ecdsa_der::ecdsa_to_der};
use crate::requests::{AuthenticatorData, PasskeyAssertion, PasskeySignature};
use crate::signing::poster_cli::{PasskeyPublicKey, PosterCliRequest};

/// The RP ID the fixtures assert for
pub const RP_ID: &str = "subliminal.technology";

/// One credential on a soft security key
#[derive(Clone)]
pub struct SoftSecurityKey(Key);

#[derive(Clone)]
enum Key {
    Es256(p256::ecdsa::SigningKey),
    Ed25519(SigningKey),
}

impl std::fmt::Debug for SoftSecurityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SoftSecurityKey({:?})", self.algorithm())
    }
}

impl SoftSecurityKey {
    /// The key `seed` names in `algorithm`: the same seed, the same key
    pub fn new(algorithm: SignatureAlgorithm, seed: u64) -> Self {
        let mut counter = 0u32;
        loop {
            let bytes: [u8; 32] = Sha256::new()
                .chain_update(b"agora/soft-security-key/v1\n")
                .chain_update(seed.to_be_bytes())
                .chain_update(counter.to_be_bytes())
                .finalize()
                .into();
            match algorithm {
                SignatureAlgorithm::Ed25519 => {
                    return Self(Key::Ed25519(SigningKey::from_bytes(&bytes)));
                }
                // A digest at or above the group order (odds about 2^-32)
                // is no scalar: draw the next
                SignatureAlgorithm::EcdsaP256 => {
                    if let Ok(key) = p256::ecdsa::SigningKey::from_slice(&bytes)
                    {
                        return Self(Key::Es256(key));
                    }
                }
            }
            counter += 1;
        }
    }

    pub fn es256(seed: u64) -> Self {
        Self::new(SignatureAlgorithm::EcdsaP256, seed)
    }

    pub fn ed25519(seed: u64) -> Self {
        Self::new(SignatureAlgorithm::Ed25519, seed)
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self.0 {
            Key::Es256(_) => SignatureAlgorithm::EcdsaP256,
            Key::Ed25519(_) => SignatureAlgorithm::Ed25519,
        }
    }

    /// Its public key, as the server builds it from what it stored
    pub fn public_key(&self) -> PasskeyPublicKey {
        match &self.0 {
            Key::Es256(key) => PasskeyPublicKey::Es256(
                crate::operator_signer::EcdsaP256PublicKey::from_p256(
                    key.verifying_key(),
                ),
            ),
            Key::Ed25519(key) => PasskeyPublicKey::Ed25519(key.verifying_key()),
        }
    }

    /// An ES256 key's `x` and `y`, for building the key from coordinates
    /// ([`PasskeyPublicKey::es256`],
    /// [`es256_compressed`](PasskeyPublicKey::es256_compressed)); `None`
    /// for Ed25519
    pub fn es256_point(&self) -> Option<([u8; 32], [u8; 32])> {
        let Key::Es256(key) = &self.0 else {
            return None;
        };
        let point = key.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        Some((
            bytes[1..33].try_into().expect("x"),
            bytes[33..65].try_into().expect("y"),
        ))
    }

    /// The 37 bytes a key sends with an assertion: `SHA-256(rp_id)`,
    /// `flags`, `counter` big-endian
    pub fn authenticator_data(
        rp_id: &str,
        flags: u8,
        counter: u32,
    ) -> AuthenticatorData {
        let mut bytes = Sha256::digest(rp_id.as_bytes()).to_vec();
        bytes.push(flags);
        bytes.extend(counter.to_be_bytes());
        AuthenticatorData::try_from(bytes).expect("37 bytes")
    }

    /// Its signature over `authenticator_data ‖ client_data_hash`, whatever
    /// the bytes are
    pub fn sign(
        &self,
        authenticator_data: &[u8],
        client_data_hash: &[u8; 32],
    ) -> PasskeySignature {
        let mut message = authenticator_data.to_vec();
        message.extend_from_slice(client_data_hash);
        let bytes = match &self.0 {
            Key::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(&message);
                ecdsa_to_der(&signature.to_bytes())
            }
            Key::Ed25519(key) => key.sign(&message).to_bytes().to_vec(),
        };
        PasskeySignature::try_from(bytes).expect("a signature's length")
    }

    /// `authenticatorGetAssertion` with this `client_data_hash`: the
    /// authenticator data for `rp_id`, `flags` and `counter`, and its
    /// signature
    pub fn get_assertion(
        &self,
        rp_id: &str,
        client_data_hash: &[u8; 32],
        flags: u8,
        counter: u32,
    ) -> (AuthenticatorData, PasskeySignature) {
        let data = Self::authenticator_data(rp_id, flags, counter);
        let signature = self.sign(data.as_bytes(), client_data_hash);
        (data, signature)
    }

    /// What the CLI sends for `request`: the request's credential and nonce,
    /// and an assertion over its client data hash for [`RP_ID`]
    pub fn assert(
        &self,
        request: &PosterCliRequest<'_>,
        flags: u8,
        counter: u32,
    ) -> PasskeyAssertion {
        self.assert_for(RP_ID, request, flags, counter)
    }

    /// [`Self::assert`] for another RP ID
    pub fn assert_for(
        &self,
        rp_id: &str,
        request: &PosterCliRequest<'_>,
        flags: u8,
        counter: u32,
    ) -> PasskeyAssertion {
        let hash = request
            .client_data_hash()
            .expect("a request with no newline in a part");
        let (authenticator_data, signature) =
            self.get_assertion(rp_id, &hash, flags, counter);
        PasskeyAssertion {
            credential_id: request.credential().clone(),
            request_nonce: request.nonce(),
            authenticator_data,
            signature,
        }
    }
}

#[cfg(feature = "agora-client")]
pub use device::{Asked, CannedPrompt, SoftDevice};

/// [`SoftSecurityKey`] as a [`SecurityKey`](crate::signer::SecurityKey)
/// (feature `agora-client` as well): one credential on a key with a PIN, a
/// counter that rises on every assertion, and a [`PosterPrompt`] it asks
/// for the PIN and tells of a touch, as the ctap-ask adapter does
///
/// [`PosterPrompt`]: crate::signer::PosterPrompt
#[cfg(feature = "agora-client")]
mod device {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    use super::SoftSecurityKey;
    use crate::ids::PasskeyCredentialId;
    use crate::requests::{AuthenticatorData, PasskeySignature};
    use crate::signer::{
        FoundCredential, Pin, PosterPrompt, RpId, SecurityKey,
        SecurityKeyError, Verification, VerifyWhy,
    };

    /// One assertion a [`SoftDevice`] made, as it was asked
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Asked {
        pub presence: bool,
        pub verified: bool,
        pub preimage: Vec<u8>,
        /// The counter it signed
        pub counter: u32,
    }

    /// What a [`SoftDevice`]'s verification holds: which device made it
    struct SoftToken(u64);

    struct State {
        counter: u32,
        retries: u32,
        untouched: bool,
        asked: Vec<Asked>,
    }

    /// A soft key with one passkey on it ([`SoftSecurityKey`]), a PIN and a
    /// prompt. Its counter starts at 0 and rises by `step` (1 unless
    /// [`Self::with_step`]) on every assertion, a listing's included: a
    /// real key's counter is the key's, and rises by one or more
    pub struct SoftDevice {
        id: u64,
        key: SoftSecurityKey,
        credential: PasskeyCredentialId,
        user_name: Option<String>,
        pin: Zeroizing<String>,
        step: u32,
        prompt: Arc<dyn PosterPrompt>,
        state: Mutex<State>,
    }

    impl std::fmt::Debug for SoftDevice {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "SoftDevice({:?})", self.key)
        }
    }

    impl SoftDevice {
        /// `key` holding `credential`, its PIN `pin`, asking `prompt`
        pub fn new(
            key: SoftSecurityKey,
            credential: PasskeyCredentialId,
            pin: &str,
            prompt: Arc<dyn PosterPrompt>,
        ) -> Self {
            static IDS: AtomicU64 = AtomicU64::new(1);
            Self {
                id: IDS.fetch_add(1, Ordering::Relaxed),
                key,
                credential,
                user_name: None,
                pin: Zeroizing::new(pin.to_owned()),
                step: 1,
                prompt,
                state: Mutex::new(State {
                    counter: 0,
                    retries: 8,
                    untouched: false,
                    asked: Vec::new(),
                }),
            }
        }

        /// The counter rises by `step` an assertion
        pub fn with_step(mut self, step: u32) -> Self {
            self.step = step;
            self
        }

        /// The account name the key gives under verification
        pub fn with_user_name(mut self, name: &str) -> Self {
            self.user_name = Some(name.to_owned());
            self
        }

        /// From now on, sign without the User Present flag even when a
        /// touch is asked for (a key that answers without one)
        pub fn answer_untouched(&self, untouched: bool) -> &Self {
            self.state().untouched = untouched;
            self
        }

        pub fn key(&self) -> &SoftSecurityKey {
            &self.key
        }

        pub fn credential(&self) -> &PasskeyCredentialId {
            &self.credential
        }

        /// The counter as it stands
        pub fn counter(&self) -> u32 {
            self.state().counter
        }

        /// PIN attempts left
        pub fn retries(&self) -> u32 {
            self.state().retries
        }

        /// Every assertion it made, in order
        pub fn asked(&self) -> Vec<Asked> {
            self.state().asked.clone()
        }

        fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.state.lock().expect("the soft device's state")
        }

        /// `verified` is one of this device's
        fn check(
            &self,
            verified: &Verification,
        ) -> Result<(), SecurityKeyError> {
            match verified.downcast::<SoftToken>() {
                Some(token) if token.0 == self.id => Ok(()),
                _ => Err(SecurityKeyError::OtherVerification),
            }
        }

        fn sign(
            &self,
            rp_id: &RpId,
            preimage: &[u8],
            presence: bool,
            verified: bool,
        ) -> (AuthenticatorData, PasskeySignature) {
            let mut state = self.state();
            state.counter += self.step;
            let mut flags = 0;
            if presence && !state.untouched {
                flags |= AuthenticatorData::UP;
            }
            if verified {
                flags |= AuthenticatorData::UV;
            }
            let counter = state.counter;
            state.asked.push(Asked {
                presence,
                verified,
                preimage: preimage.to_vec(),
                counter,
            });
            let hash: [u8; 32] = Sha256::digest(preimage).into();
            self.key
                .get_assertion(rp_id.as_str(), &hash, flags, counter)
        }
    }

    #[async_trait::async_trait]
    impl SecurityKey for SoftDevice {
        async fn get_assertion(
            &self,
            rp_id: &RpId,
            credential: &PasskeyCredentialId,
            preimage: &[u8],
            presence: bool,
            verified: Option<&Verification>,
        ) -> Result<(AuthenticatorData, PasskeySignature), SecurityKeyError>
        {
            if credential != &self.credential {
                return Err(SecurityKeyError::NoCredential {
                    rp_id: rp_id.clone(),
                });
            }
            if let Some(v) = verified {
                self.check(v)?;
            }
            if presence {
                self.prompt.touch_needed();
            }
            Ok(self.sign(rp_id, preimage, presence, verified.is_some()))
        }

        async fn verify(
            &self,
            _rp_id: &RpId,
            why: VerifyWhy,
        ) -> Result<Verification, SecurityKeyError> {
            let retries = self.retries();
            if retries < 3 {
                return Err(SecurityKeyError::FewRetries {
                    retries_left: retries,
                });
            }
            let pin = self
                .prompt
                .pin(why, Some(retries))
                .await
                .ok_or(SecurityKeyError::NoPin)?;
            if pin.expose() != self.pin.as_str() {
                let mut state = self.state();
                state.retries -= 1;
                return Err(SecurityKeyError::WrongPin {
                    retries_left: Some(state.retries),
                });
            }
            self.state().retries = 8;
            Ok(Verification::new(SoftToken(self.id)))
        }

        async fn discover(
            &self,
            rp_id: &RpId,
            verified: &Verification,
        ) -> Result<Vec<FoundCredential>, SecurityKeyError> {
            self.check(verified)?;
            self.sign(
                rp_id,
                crate::signing::poster_cli::DISCOVER_CONTEXT,
                false,
                true,
            );
            Ok(vec![FoundCredential {
                credential: self.credential.clone(),
                user_name: self.user_name.clone(),
                user_display_name: None,
            }])
        }
    }

    /// A [`PosterPrompt`] with canned answers: the PINs it gives, in order
    /// (none left: no PIN), and a record of what it was asked
    #[derive(Default)]
    pub struct CannedPrompt {
        pins: Mutex<VecDeque<Option<String>>>,
        asked: Mutex<Vec<(VerifyWhy, Option<u32>)>>,
        touches: AtomicUsize,
        waited: Mutex<Vec<std::path::PathBuf>>,
        /// Told of each wait as it is said
        on_wait: Mutex<Option<std::sync::mpsc::Sender<std::path::PathBuf>>>,
    }

    impl CannedPrompt {
        /// Answering with `pins` in turn
        pub fn new<'a>(pins: impl IntoIterator<Item = &'a str>) -> Self {
            Self {
                pins: Mutex::new(
                    pins.into_iter().map(|p| Some(p.to_owned())).collect(),
                ),
                ..Self::default()
            }
        }

        /// Give `pin` next, after those already given
        pub fn push(&self, pin: Option<&str>) {
            self.pins
                .lock()
                .expect("the pins")
                .push_back(pin.map(str::to_owned));
        }

        /// Why the PIN was asked for each time, and the retries shown
        pub fn asked(&self) -> Vec<(VerifyWhy, Option<u32>)> {
            self.asked.lock().expect("the asked").clone()
        }

        /// How many times a touch was asked for
        pub fn touches(&self) -> usize {
            self.touches.load(Ordering::SeqCst)
        }

        /// The lock files it was told a request waits for, in order
        pub fn waited(&self) -> Vec<std::path::PathBuf> {
            self.waited.lock().expect("the waits").clone()
        }

        /// The lock files it is told a request waits for from now on, each
        /// as it is said: a signal that a request has reached the wait
        pub fn on_wait(&self) -> std::sync::mpsc::Receiver<std::path::PathBuf> {
            let (tx, rx) = std::sync::mpsc::channel();
            *self.on_wait.lock().expect("the wait's signal") = Some(tx);
            rx
        }
    }

    impl std::fmt::Debug for CannedPrompt {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("CannedPrompt([REDACTED])")
        }
    }

    #[async_trait::async_trait]
    impl PosterPrompt for CannedPrompt {
        async fn pin(
            &self,
            why: VerifyWhy,
            retries_left: Option<u32>,
        ) -> Option<Pin> {
            self.asked
                .lock()
                .expect("the asked")
                .push((why, retries_left));
            let next = self.pins.lock().expect("the pins").pop_front()??;
            Some(Pin::new(Zeroizing::new(next)))
        }

        fn touch_needed(&self) {
            self.touches.fetch_add(1, Ordering::SeqCst);
        }

        fn waiting_for_turn(&self, lock_file: &std::path::Path) {
            self.waited
                .lock()
                .expect("the waits")
                .push(lock_file.to_owned());
            if let Some(tx) = &*self.on_wait.lock().expect("the wait's signal")
            {
                // A test that stopped listening has its answer already
                let _ = tx.send(lock_file.to_owned());
            }
        }
    }
}
