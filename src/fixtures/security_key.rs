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
