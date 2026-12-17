//! Checking a command-line assertion (feature `p256`): the passkey's
//! signature over `authenticatorData ‖ clientDataHash`, where the hash is
//! the [`PosterCliRequest`]'s, rebuilt by the server from the request.
//!
//! What this checks is the assertion alone: the credential and nonce it
//! names, the authenticator data's shape and RP ID hash, and the
//! signature. The flags ([`RequestClass::admit`]), the counter
//! ([`AuthenticatorData::advances_past`]), the timestamp and everything
//! about the passkey's standing are the gate's.
//!
//! Every refusal is one [`AssertionRejected`]: one answer on the wire,
//! with its [`RejectReason`] for the server's log.

use std::ops::Deref;

use sha2::{Digest, Sha256};

use super::{PosterCliRequest, RequestClass};
use crate::crypto::VerifyingKey;
use crate::operator_signer::{
    EcdsaP256PublicKey, KeyError, SignatureAlgorithm, ecdsa_der::ecdsa_from_der,
};
use crate::requests::{AuthenticatorData, PasskeyAssertion, PasskeySignature};

/// A passkey's public key, as far as the command line can use one: ES256
/// (COSE `-7`) or EdDSA over Ed25519 (`-8`). Built by the server from the
/// credential it stored at registration
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyPublicKey {
    Es256(EcdsaP256PublicKey),
    Ed25519(VerifyingKey),
}

impl PasskeyPublicKey {
    /// From `x` and the sign of `y` (RFC 9053 7.1.1's compressed EC2 key,
    /// which is what `webauthn_rp` keeps). Refused when no point on P-256
    /// has that `x`
    pub fn es256_compressed(
        x: &[u8; 32],
        y_is_odd: bool,
    ) -> Result<Self, KeyError> {
        let mut sec1 = [0u8; 33];
        sec1[0] = if y_is_odd { 0x03 } else { 0x02 };
        sec1[1..].copy_from_slice(x);
        EcdsaP256PublicKey::from_sec1(&sec1).map(Self::Es256)
    }

    /// From both coordinates. Refused when they are no point on P-256
    pub fn es256(x: &[u8; 32], y: &[u8; 32]) -> Result<Self, KeyError> {
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(x);
        sec1[33..].copy_from_slice(y);
        EcdsaP256PublicKey::from_sec1(&sec1).map(Self::Es256)
    }

    /// From its 32 bytes. Refused when they are no point, or a point of
    /// small order (which [`VerifyingKey::verify_strict`] would refuse at
    /// every signature anyway)
    pub fn ed25519(key: &[u8; 32]) -> Result<Self, KeyError> {
        VerifyingKey::from_bytes(key)
            .ok()
            .filter(|k| !k.is_weak())
            .map(Self::Ed25519)
            .ok_or(KeyError::InvalidEd25519Point)
    }

    /// From a COSE_Key (RFC 9052 § 7): one definite-length CBOR map with
    /// integer labels and nothing after it. ES256 is `{1: 2, 3: -7, -1: 1,
    /// -2: x, -3: y}`, `y` its 32 bytes or the sign bit (RFC 9053 7.1.1's
    /// compressed form, which agora-server writes for a passkey that kept
    /// no registration evidence); EdDSA is `{1: 1, 3: -8, -1: 6, -2: x}`.
    /// Any other label, a label twice, or another algorithm is refused
    pub fn from_cose(bytes: &[u8]) -> Result<Self, CoseKeyError> {
        use crate::operator_signer::cbor::{cbor_head, cbor_item_len};
        if cbor_item_len(bytes, 0) != Some(bytes.len()) {
            return Err(CoseKeyError::NotOneItem);
        }
        let (major, count, mut at) =
            cbor_head(bytes).ok_or(CoseKeyError::NotOneItem)?;
        if major != 5 {
            return Err(CoseKeyError::NotAMap);
        }
        // CBOR integers: major 0 is n, major 1 is -1 - n
        let int = |at: &mut usize| -> Option<i64> {
            let (major, n, head) = cbor_head(&bytes[*at..])?;
            let n = i64::try_from(n).ok()?;
            *at += head;
            match major {
                0 => Some(n),
                1 => Some(-1 - n),
                _ => None,
            }
        };
        let (mut kty, mut alg, mut crv) = (None, None, None);
        let (mut x, mut y): (Option<&[u8]>, Option<CoseY<'_>>) = (None, None);
        for _ in 0..count {
            let label = int(&mut at).ok_or(CoseKeyError::Label)?;
            let len = cbor_item_len(&bytes[at..], 0)
                .ok_or(CoseKeyError::NotOneItem)?;
            let value = &bytes[at..at + len];
            at += len;
            let (major, n, head) =
                cbor_head(value).ok_or(CoseKeyError::NotOneItem)?;
            let as_int = || match major {
                0 => i64::try_from(n).ok(),
                1 => i64::try_from(n).ok().map(|n| -1 - n),
                _ => None,
            };
            let as_bytes = || (major == 2).then(|| &value[head..]);
            let fresh = |slot_full: bool| {
                if slot_full {
                    Err(CoseKeyError::Duplicate { label })
                } else {
                    Ok(())
                }
            };
            let bad = CoseKeyError::Value { label };
            match label {
                1 => {
                    fresh(kty.is_some())?;
                    kty = Some(as_int().ok_or(bad)?);
                }
                3 => {
                    fresh(alg.is_some())?;
                    alg = Some(as_int().ok_or(bad)?);
                }
                -1 => {
                    fresh(crv.is_some())?;
                    crv = Some(as_int().ok_or(bad)?);
                }
                -2 => {
                    fresh(x.is_some())?;
                    x = Some(as_bytes().ok_or(bad)?);
                }
                -3 => {
                    fresh(y.is_some())?;
                    y = Some(match value {
                        [0xf4] => CoseY::Sign(false),
                        [0xf5] => CoseY::Sign(true),
                        _ => CoseY::Bytes(as_bytes().ok_or(bad)?),
                    });
                }
                _ => return Err(CoseKeyError::UnknownLabel { label }),
            }
        }
        let missing = |label| CoseKeyError::Missing { label };
        let (kty, alg, crv) = (
            kty.ok_or(missing(1))?,
            alg.ok_or(missing(3))?,
            crv.ok_or(missing(-1))?,
        );
        let x: &[u8; 32] = x
            .ok_or(missing(-2))?
            .try_into()
            .map_err(|_| CoseKeyError::Value { label: -2 })?;
        match (kty, alg, crv) {
            (2, -7, 1) => match y.ok_or(missing(-3))? {
                CoseY::Sign(odd) => Self::es256_compressed(x, odd),
                CoseY::Bytes(y) => Self::es256(
                    x,
                    y.try_into()
                        .map_err(|_| CoseKeyError::Value { label: -3 })?,
                ),
            }
            .map_err(CoseKeyError::Key),
            (1, -8, 6) => match y {
                Some(_) => Err(CoseKeyError::UnknownLabel { label: -3 }),
                None => Self::ed25519(x).map_err(CoseKeyError::Key),
            },
            _ => Err(CoseKeyError::Unsupported { kty, alg, crv }),
        }
    }

    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Es256(_) => SignatureAlgorithm::EcdsaP256,
            Self::Ed25519(_) => SignatureAlgorithm::Ed25519,
        }
    }

    /// Check `signature` over `authenticator_data ‖ client_data_hash`. ES256
    /// is DER (strict) with `r` and `s` in `[1, n)`, a high `s` accepted, as
    /// WebAuthn signatures are not normalized; Ed25519 is checked strictly
    pub(crate) fn verify_signature(
        &self,
        authenticator_data: &AuthenticatorData,
        client_data_hash: &[u8; 32],
        signature: &PasskeySignature,
    ) -> Result<(), RejectReason> {
        let mut message = authenticator_data.as_bytes().to_vec();
        message.extend_from_slice(client_data_hash);
        match self {
            Self::Es256(key) => {
                use p256::ecdsa::signature::Verifier;
                let r_s = ecdsa_from_der::<32>(signature.as_bytes())
                    .ok_or(RejectReason::SignatureEncoding)?;
                let signature = p256::ecdsa::Signature::from_slice(&r_s)
                    .map_err(|_| RejectReason::SignatureScalar)?;
                key.to_p256()
                    .verify(&message, &signature)
                    .map_err(|_| RejectReason::BadSignature)
            }
            Self::Ed25519(key) => {
                let bytes: &[u8; 64] = signature
                    .as_bytes()
                    .try_into()
                    .map_err(|_| RejectReason::SignatureEncoding)?;
                key.verify_strict(
                    &message,
                    &crate::crypto::Signature::from_bytes(bytes),
                )
                .map_err(|_| RejectReason::BadSignature)
            }
        }
    }
}

/// A COSE key's `y`: its bytes, or only its sign
enum CoseY<'a> {
    Bytes(&'a [u8]),
    Sign(bool),
}

/// Why [`PasskeyPublicKey::from_cose`] refused a COSE key
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CoseKeyError {
    #[error("a COSE key is one definite-length CBOR item and nothing after it")]
    NotOneItem,
    #[error("a COSE key is a CBOR map")]
    NotAMap,
    #[error("a COSE key's labels here are integers")]
    Label,
    #[error("the COSE key has label {label} twice")]
    Duplicate { label: i64 },
    #[error(
        "the COSE key's label {label} is not one an ES256 or EdDSA key has"
    )]
    UnknownLabel { label: i64 },
    #[error(
        "the COSE key's label {label} has a value of the wrong type or length"
    )]
    Value { label: i64 },
    #[error("the COSE key has no label {label}")]
    Missing { label: i64 },
    #[error(
        "the COSE key is kty {kty}, alg {alg}, crv {crv}: only ES256 on P-256 \
         (2, -7, 1) and EdDSA on Ed25519 (1, -8, 6) are read"
    )]
    Unsupported { kty: i64, alg: i64, crv: i64 },
    #[error("the COSE key's point is no key: {0}")]
    Key(KeyError),
}

/// Why an assertion was refused: for the server's log only. On the wire
/// every one is the same answer
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum RejectReason {
    #[error("the assertion names another credential than the request")]
    OtherCredential,
    #[error("the assertion carries another nonce than the request")]
    OtherNonce,
    #[error("the request has a newline in a part, so it has no preimage")]
    Preimage,
    #[error("a stored preimage does not hash to the stored client data hash")]
    PreimageMismatch,
    #[error(
        "a stored record's credential or nonce is not the one its preimage \
         names (or it keeps a preimage and no nonce)"
    )]
    RecordNotItsPreimage,
    #[error("authenticator data of {got} bytes, not 37")]
    AuthenticatorDataLength { got: usize },
    #[error("authenticator data with the AT flag (attested credential data)")]
    AttestedCredentialData,
    #[error("authenticator data with the ED flag (extension data)")]
    ExtensionData,
    #[error("authenticator data with BS set and BE clear")]
    BackedUpNotEligible,
    #[error("the rpIdHash is not the SHA-256 of the RP ID")]
    RpIdHash,
    #[error(
        "the signature is not the key's encoding (strict DER for ES256, 64 bytes for EdDSA)"
    )]
    SignatureEncoding,
    #[error(
        "the ES256 signature's r or s is zero or not below the group order"
    )]
    SignatureScalar,
    #[error("the signature does not verify")]
    BadSignature,
}

impl RejectReason {
    /// A short name for a log field
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OtherCredential => "other_credential",
            Self::OtherNonce => "other_nonce",
            Self::Preimage => "preimage",
            Self::PreimageMismatch => "preimage_mismatch",
            Self::RecordNotItsPreimage => "record_not_its_preimage",
            Self::AuthenticatorDataLength { .. } => "authenticator_data_length",
            Self::AttestedCredentialData => "attested_credential_data",
            Self::ExtensionData => "extension_data",
            Self::BackedUpNotEligible => "backed_up_not_eligible",
            Self::RpIdHash => "rp_id_hash",
            Self::SignatureEncoding => "signature_encoding",
            Self::SignatureScalar => "signature_scalar",
            Self::BadSignature => "bad_signature",
        }
    }
}

/// An assertion that did not verify. Its `Display` and `Debug` say only
/// that, so neither can leak which check failed; [`Self::reason`] is for
/// the log
#[derive(Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{}", Self::TEXT)]
pub struct AssertionRejected(RejectReason);

impl std::fmt::Debug for AssertionRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AssertionRejected({:?})", Self::TEXT)
    }
}

impl AssertionRejected {
    const TEXT: &str = "the assertion did not verify";

    pub const fn reason(&self) -> RejectReason {
        self.0
    }
}

impl From<RejectReason> for AssertionRejected {
    fn from(reason: RejectReason) -> Self {
        Self(reason)
    }
}

/// Authenticator data whose signature verified: its flags and counter are
/// the passkey's word (UP, UV, BE, BS and the sign count, through
/// [`AuthenticatorData`]'s methods)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified<'a>(&'a AuthenticatorData);

impl Deref for Verified<'_> {
    type Target = AuthenticatorData;

    fn deref(&self) -> &AuthenticatorData {
        self.0
    }
}

impl Verified<'_> {
    /// [`RequestClass::admit`] on these flags
    pub fn admit(
        &self,
        class: RequestClass,
    ) -> Result<(), crate::errors::RefusalCode> {
        class.admit(self.0)
    }
}

/// Check `assertion` for `request` against the passkey's `key`, with the
/// site's `rp_id` (the RP ID the passkey was registered under).
///
/// The assertion must name the request's credential and nonce, and its
/// authenticator data must be exactly 37 bytes (no attested credential
/// data and no extensions, by length and by flag) with the RP ID's hash
pub fn verify<'a>(
    key: &PasskeyPublicKey,
    rp_id: &str,
    request: &PosterCliRequest<'_>,
    assertion: &'a PasskeyAssertion,
) -> Result<Verified<'a>, AssertionRejected> {
    if &assertion.credential_id != request.credential() {
        return Err(RejectReason::OtherCredential.into());
    }
    if assertion.request_nonce != request.nonce() {
        return Err(RejectReason::OtherNonce.into());
    }
    let client_data_hash = request
        .client_data_hash()
        .map_err(|_| RejectReason::Preimage)?;
    verify_signed(
        key,
        rp_id,
        &assertion.authenticator_data,
        &client_data_hash,
        &assertion.signature,
    )
}

/// The checks of [`verify`] after the request: the authenticator data's
/// shape and RP ID hash, and the signature over it and `client_data_hash`.
/// For a stored record, which keeps the hash and not the request
/// ([`PosterAssertionRecord::verify`](crate::operator::PosterAssertionRecord::verify)).
/// Crate-private: a request's hash is always rebuilt by [`verify`], never
/// taken from a caller
pub(crate) fn verify_signed<'a>(
    key: &PasskeyPublicKey,
    rp_id: &str,
    authenticator_data: &'a AuthenticatorData,
    client_data_hash: &[u8; 32],
    signature: &PasskeySignature,
) -> Result<Verified<'a>, AssertionRejected> {
    let got = authenticator_data.as_bytes().len();
    if got != AuthenticatorData::HEADER_LEN {
        return Err(RejectReason::AuthenticatorDataLength { got }.into());
    }
    let flags = authenticator_data.flags();
    if flags & AuthenticatorData::AT != 0 {
        return Err(RejectReason::AttestedCredentialData.into());
    }
    if flags & AuthenticatorData::ED != 0 {
        return Err(RejectReason::ExtensionData.into());
    }
    if authenticator_data.backed_up() && !authenticator_data.backup_eligible() {
        return Err(RejectReason::BackedUpNotEligible.into());
    }
    let rp_id_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
    if authenticator_data.rp_id_hash() != rp_id_hash {
        return Err(RejectReason::RpIdHash.into());
    }
    key.verify_signature(authenticator_data, client_data_hash, signature)?;
    Ok(Verified(authenticator_data))
}

#[cfg(test)]
mod tests {
    use super::super::{PosterRoute, RequestTarget};
    use super::*;
    use crate::fixtures::security_key::{RP_ID, SoftSecurityKey};
    use crate::ids::{AgentId, PasskeyCredentialId};
    use crate::operator_signer::ecdsa_der::ecdsa_to_der;
    use crate::requests::RequestNonce;

    const POSTER: &str = "0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10";
    const BODY: &[u8] = br#"{"action":"open_check_window"}"#;
    const NONCE: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff,
    ];
    const UP: u8 = AuthenticatorData::UP;

    fn credential() -> PasskeyCredentialId {
        PasskeyCredentialId::try_from((1..=64).collect::<Vec<u8>>()).unwrap()
    }

    /// `signing::poster_cli`'s vector request for a post: its client data
    /// hash is `7ac59ec4…`, pinned there
    fn post<'a>(cred: &'a PasskeyCredentialId) -> PosterCliRequest<'a> {
        PosterCliRequest::new(
            PosterRoute::Post,
            RequestTarget {
                host: "Subliminal.Technology",
                path_and_query: "/agora/api/social/posts",
            },
            BODY,
            POSTER.parse().unwrap(),
            cred,
            RequestNonce::from(NONCE),
            1_761_782_400,
        )
        .unwrap()
    }

    fn reason<T: std::fmt::Debug>(
        r: Result<T, AssertionRejected>,
    ) -> RejectReason {
        r.unwrap_err().reason()
    }

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    fn signature(s: &str) -> PasskeySignature {
        PasskeySignature::try_from(hex::decode(s).unwrap()).unwrap()
    }

    /// Signed by Python's `cryptography` 41.0.7 (`tools/poster_cli_vectors.py`)
    /// over `post`'s request: `UP`, counter 7, RP ID `subliminal.technology`
    struct Vector {
        x: &'static str,
        y: &'static str,
        y_is_odd: bool,
        low_s: &'static str,
        high_s: &'static str,
    }

    const AUTH_DATA: &str = "c922ff4674c9368dac05091ce725b72b768842701d52c00f3dd626677ce25f440100000007";

    const ES256: [Vector; 2] = [
        Vector {
            x: "93512bb309576bb2b18954f71256d0e6e6c827bfde3bf3d2faf530b386129129",
            y: "ac2541a945288b43e25236b7cc5c7bb2a25fb8910a7ef33f690f95ef3b1d8baa",
            y_is_odd: false,
            // `s` is 31 bytes whose top bit is set: a leading zero, 32
            low_s: "30450221008b95841c5f948b74581b80f7cc089ebc480d04011a1c4e9dc98313b7c77bf8fa022000925ba3323fd1d41980a856cb31cfd98742f502024d5bed6d71b0eb22be4df3",
            high_s: "30460221008b95841c5f948b74581b80f7cc089ebc480d04011a1c4e9dc98313b7c77bf8fa022100ff6da45bcdc02e2ce67f57a934ce302635a405aba4ca4297864819d7d9a4d75e",
        },
        Vector {
            x: "db6925c189a4a94f7dffa641facb495ce15c241b186fc5a798c3b50bac730f7d",
            y: "187c1a60895882aee1d1e3bb276defd8d92dde6c0a47c3ab17c4591445db785d",
            y_is_odd: true,
            low_s: "3045022100acffd8b3ce2bdcc32cf67e3024d5dec771e06040e8b5b2d3475f4f1f697121fa0220432f741cf535ef592bdbdfa179b95a4c4fbafb1b4b1dd4d16d5bb32f6dca1fda",
            high_s: "3046022100acffd8b3ce2bdcc32cf67e3024d5dec771e06040e8b5b2d3475f4f1f697121fa022100bcd08be20aca10a7d424205e8646a5b36d2bff925bf9c9b3865e17938e990577",
        },
    ];

    const ED25519_KEY: &str =
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const ED25519_SIG: &str = "ddc4e7b7d83b6ad100d16e9f1975c92b1ded176100146740d16ae999025f6721c490c0f978b97eb33811cc7ac7847e59a8a0a3fb4b2739737c8e10f20f684e0e";

    fn vector_assertion(
        cred: &PasskeyCredentialId,
        sig: &str,
    ) -> PasskeyAssertion {
        PasskeyAssertion {
            credential_id: cred.clone(),
            request_nonce: RequestNonce::from(NONCE),
            authenticator_data: AuthenticatorData::try_from(
                hex::decode(AUTH_DATA).unwrap(),
            )
            .unwrap(),
            signature: signature(sig),
        }
    }

    /// Both parities of `y`, the key compressed and not, `s` low and high,
    /// against signatures made elsewhere; the wrong parity fails
    #[test]
    fn independent_es256_vectors() {
        let cred = credential();
        let request = post(&cred);
        assert_eq!(
            hex::encode(request.client_data_hash().unwrap()),
            "7ac59ec42b0642a7cd7d23fd7fd1fe695be3fa30b7cea95808193b2d6618e417"
        );
        for v in ES256 {
            let (x, y) = (hex32(v.x), hex32(v.y));
            assert_eq!(y[31] & 1 == 1, v.y_is_odd);
            let compressed =
                PasskeyPublicKey::es256_compressed(&x, v.y_is_odd).unwrap();
            let full = PasskeyPublicKey::es256(&x, &y).unwrap();
            assert_eq!(compressed, full);
            for sig in [v.low_s, v.high_s] {
                let assertion = vector_assertion(&cred, sig);
                for key in [&compressed, &full] {
                    let verified =
                        verify(key, RP_ID, &request, &assertion).unwrap();
                    assert!(
                        verified.user_present() && !verified.user_verified()
                    );
                    assert!(
                        !verified.backup_eligible() && !verified.backed_up()
                    );
                    assert_eq!(verified.sign_count(), 7);
                    assert!(
                        verified.advances_past(6) && !verified.advances_past(7)
                    );
                    assert_eq!(verified.admit(RequestClass::Write), Ok(()));
                }
                let wrong = PasskeyPublicKey::es256_compressed(&x, !v.y_is_odd)
                    .unwrap();
                assert_eq!(
                    reason(verify(&wrong, RP_ID, &request, &assertion)),
                    RejectReason::BadSignature
                );
            }
        }
        // The two keys' signatures are not each other's
        let other =
            PasskeyPublicKey::es256(&hex32(ES256[1].x), &hex32(ES256[1].y))
                .unwrap();
        assert_eq!(
            reason(verify(
                &other,
                RP_ID,
                &request,
                &vector_assertion(&cred, ES256[0].low_s)
            )),
            RejectReason::BadSignature
        );
    }

    #[test]
    fn independent_ed25519_vector() {
        let cred = credential();
        let request = post(&cred);
        let key = PasskeyPublicKey::ed25519(&hex32(ED25519_KEY)).unwrap();
        let assertion = vector_assertion(&cred, ED25519_SIG);
        assert_eq!(
            verify(&key, RP_ID, &request, &assertion)
                .unwrap()
                .sign_count(),
            7
        );
        // An ES256 key does not take it, nor an Ed25519 key an ES256 one
        let es =
            PasskeyPublicKey::es256(&hex32(ES256[0].x), &hex32(ES256[0].y))
                .unwrap();
        assert_eq!(
            reason(verify(&es, RP_ID, &request, &assertion)),
            RejectReason::SignatureEncoding
        );
        assert_eq!(
            reason(verify(
                &key,
                RP_ID,
                &request,
                &vector_assertion(&cred, ES256[0].low_s)
            )),
            RejectReason::SignatureEncoding
        );
        // A non-canonical S (S + L) is refused by the strict check
        let mut sig = hex::decode(ED25519_SIG).unwrap();
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
            0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for (s, l) in sig[32..].iter_mut().zip(L) {
            let sum = u16::from(*s) + u16::from(l) + carry;
            *s = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        let mut bad = vector_assertion(&cred, ED25519_SIG);
        bad.signature = PasskeySignature::try_from(sig).unwrap();
        assert_eq!(
            reason(verify(&key, RP_ID, &request, &bad)),
            RejectReason::BadSignature
        );
    }

    #[test]
    fn keys_that_are_no_keys_are_refused() {
        // No point on P-256 has x = 1
        let mut one = [0u8; 32];
        one[31] = 1;
        assert!(PasskeyPublicKey::es256_compressed(&one, false).is_err());
        assert!(PasskeyPublicKey::es256_compressed(&one, true).is_err());
        // A real x with another point's y
        let x = hex32(ES256[0].x);
        assert!(PasskeyPublicKey::es256(&x, &hex32(ES256[1].y)).is_err());
        // Not a point at all (y = 2^248 has no x)
        assert_eq!(
            PasskeyPublicKey::ed25519(&one),
            Err(KeyError::InvalidEd25519Point)
        );
        assert_eq!(
            PasskeyPublicKey::es256(&x, &hex32(ES256[0].y))
                .unwrap()
                .algorithm(),
            SignatureAlgorithm::EcdsaP256
        );
    }

    /// `r` or `s` zero, or at the group order, and DER that isn't strict
    #[test]
    fn es256_signature_encodings() {
        let cred = credential();
        let request = post(&cred);
        let v = &ES256[0];
        let key = PasskeyPublicKey::es256(&hex32(v.x), &hex32(v.y)).unwrap();
        let good = hex::decode(v.low_s).unwrap();
        let with = |der: Vec<u8>| {
            let mut a = vector_assertion(&cred, v.low_s);
            a.signature = PasskeySignature::try_from(der).unwrap();
            reason(verify(&key, RP_ID, &request, &a))
        };
        let r_s =
            crate::operator_signer::ecdsa_der::ecdsa_from_der::<32>(&good)
                .unwrap();
        let (r, s) = r_s.split_at(32);
        let n = hex32(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        );
        let der = |r: &[u8], s: &[u8]| ecdsa_to_der(&[r, s].concat());
        assert_eq!(with(der(&[0; 32], s)), RejectReason::SignatureScalar);
        assert_eq!(with(der(r, &[0; 32])), RejectReason::SignatureScalar);
        assert_eq!(with(der(&n, s)), RejectReason::SignatureScalar);
        assert_eq!(with(der(r, &n)), RejectReason::SignatureScalar);
        assert_eq!(with(der(r, &[0xff; 32])), RejectReason::SignatureScalar);
        // Strict DER: a long-form length where the short fits
        let mut long = vec![0x30, 0x81];
        long.extend(&good[1..]);
        assert_eq!(with(long), RejectReason::SignatureEncoding);
        // An unneeded leading zero on r
        let mut padded = vec![0x30, good[1] + 1, 0x02, 0x22, 0x00];
        padded.extend(&good[4..]);
        assert_eq!(with(padded), RejectReason::SignatureEncoding);
        // A trailing byte
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(with(trailing), RejectReason::SignatureEncoding);
        // An Ed25519-sized signature on an ES256 key
        assert_eq!(with(vec![0x30; 64]), RejectReason::SignatureEncoding);
        // And the same pair re-encoded strictly verifies
        let mut a = vector_assertion(&cred, v.low_s);
        a.signature = PasskeySignature::try_from(der(r, s)).unwrap();
        assert!(verify(&key, RP_ID, &request, &a).is_ok());
    }

    /// The authenticator data: exactly 37 bytes, no AT or ED, BS only
    /// with BE, and the RP ID's hash. Signed properly each time, so the
    /// shape is what refuses it
    #[test]
    fn authenticator_data_rules() {
        let cred = credential();
        let request = post(&cred);
        let hash = request.client_data_hash().unwrap();
        for soft in [SoftSecurityKey::es256(1), SoftSecurityKey::ed25519(1)] {
            let key = soft.public_key();
            let check = |data: Vec<u8>| {
                let data = AuthenticatorData::try_from(data).unwrap();
                let signature = soft.sign(data.as_bytes(), &hash);
                verify_signed(&key, RP_ID, &data, &hash, &signature)
                    .map(|v| v.flags())
            };
            let base = SoftSecurityKey::authenticator_data(RP_ID, UP, 1)
                .as_bytes()
                .to_vec();
            assert_eq!(check(base.clone()), Ok(UP));
            // Any flags but those, the reserved bits included
            for flags in [
                0,
                UP | AuthenticatorData::UV,
                AuthenticatorData::BE,
                AuthenticatorData::BE | AuthenticatorData::BS,
                0x02,
                0x20,
            ] {
                let mut d = base.clone();
                d[32] = flags;
                assert_eq!(check(d), Ok(flags), "{flags:#04x}");
            }
            for (flags, want) in [
                (AuthenticatorData::AT, RejectReason::AttestedCredentialData),
                (
                    UP | AuthenticatorData::AT,
                    RejectReason::AttestedCredentialData,
                ),
                (AuthenticatorData::ED, RejectReason::ExtensionData),
                (AuthenticatorData::BS, RejectReason::BackedUpNotEligible),
            ] {
                let mut d = base.clone();
                d[32] = flags;
                assert_eq!(
                    check(d).map_err(|e| e.reason()),
                    Err(want),
                    "{flags:#04x}"
                );
            }
            // Over-long, with and without a flag that would explain it
            for (extra, flags) in
                [(1, UP), (40, UP | AuthenticatorData::ED), (987, UP)]
            {
                let mut d = base.clone();
                d[32] = flags;
                d.extend(vec![0xa0; extra]);
                assert_eq!(
                    check(d).map_err(|e| e.reason()),
                    Err(RejectReason::AuthenticatorDataLength {
                        got: 37 + extra
                    })
                );
            }
            // Truncated can't even be read
            assert!(AuthenticatorData::try_from(base[..36].to_vec()).is_err());
            // Another RP ID's hash, and the right one in another case
            for rp in [
                "subliminal.technology.",
                "Subliminal.Technology",
                "agora.example",
            ] {
                let d = SoftSecurityKey::authenticator_data(rp, UP, 1)
                    .as_bytes()
                    .to_vec();
                assert_eq!(
                    check(d).map_err(|e| e.reason()),
                    Err(RejectReason::RpIdHash),
                    "{rp}"
                );
            }
        }
    }

    /// Change any preimage field by one bit and the assertion fails; and
    /// the authenticator data, the signature and the hash too
    #[test]
    fn one_bit_anywhere_fails() {
        let cred = credential();
        for soft in [SoftSecurityKey::es256(2), SoftSecurityKey::ed25519(2)] {
            let key = soft.public_key();
            let request = post(&cred);
            let assertion = soft.assert(&request, UP, 9);
            assert!(verify(&key, RP_ID, &request, &assertion).is_ok());

            let flip = |s: &str| {
                let mut b = s.as_bytes().to_vec();
                *b.last_mut().unwrap() ^= 1;
                String::from_utf8(b).unwrap()
            };
            let host = flip("Subliminal.Technology");
            let path = format!("{}?a", "/agora/api/social/posts");
            let path_bit = "/agora/api/social/posts?b".to_owned();
            let body = {
                let mut b = BODY.to_vec();
                b[3] ^= 1;
                b
            };
            let poster = {
                let mut u = POSTER.parse::<uuid::Uuid>().unwrap().into_bytes();
                u[15] ^= 1;
                AgentId::from(uuid::Uuid::from_bytes(u))
            };
            let other_cred = {
                let mut c = cred.as_bytes().to_vec();
                c[0] ^= 1;
                PasskeyCredentialId::try_from(c).unwrap()
            };
            let nonce = {
                let mut n = NONCE;
                n[0] ^= 1;
                RequestNonce::from(n)
            };
            let make = |route: PosterRoute,
                        host: &str,
                        path: &str,
                        body: &[u8],
                        poster: AgentId,
                        cred: &PasskeyCredentialId,
                        nonce: RequestNonce,
                        ts: i64| {
                // A request built from leaked parts, checked against the
                // assertion made for `request`, with that request's own
                // credential and nonce so only the signature can refuse it
                let host: &'static str =
                    Box::leak(host.to_owned().into_boxed_str());
                let path: &'static str =
                    Box::leak(path.to_owned().into_boxed_str());
                let body: &'static [u8] =
                    Box::leak(body.to_vec().into_boxed_slice());
                let cred: &'static PasskeyCredentialId =
                    Box::leak(Box::new(cred.clone()));
                let changed = PosterCliRequest::new(
                    route,
                    RequestTarget {
                        host,
                        path_and_query: path,
                    },
                    body,
                    poster,
                    cred,
                    nonce,
                    ts,
                )
                .unwrap();
                let mut a = assertion.clone();
                a.credential_id = cred.clone();
                a.request_nonce = nonce;
                reason(verify(&key, RP_ID, &changed, &a))
            };
            let p = "/agora/api/social/posts";
            let h = "Subliminal.Technology";
            let poster0: AgentId = POSTER.parse().unwrap();
            let n0 = RequestNonce::from(NONCE);
            let ts = 1_761_782_400;
            // The route (class and path both), as a replay on another route
            // of the same class and method would be
            assert_eq!(
                make(
                    PosterRoute::Comment,
                    h,
                    "/agora/api/social/comments",
                    BODY,
                    poster0,
                    &cred,
                    n0,
                    ts
                ),
                RejectReason::BadSignature
            );
            for got in [
                make(PosterRoute::Post, &host, p, BODY, poster0, &cred, n0, ts),
                make(PosterRoute::Post, h, &path, BODY, poster0, &cred, n0, ts),
                make(
                    PosterRoute::Post,
                    h,
                    &path_bit,
                    BODY,
                    poster0,
                    &cred,
                    n0,
                    ts,
                ),
                make(PosterRoute::Post, h, p, &body, poster0, &cred, n0, ts),
                make(PosterRoute::Post, h, p, BODY, poster, &cred, n0, ts),
                make(
                    PosterRoute::Post,
                    h,
                    p,
                    BODY,
                    poster0,
                    &other_cred,
                    n0,
                    ts,
                ),
                make(PosterRoute::Post, h, p, BODY, poster0, &cred, nonce, ts),
                make(PosterRoute::Post, h, p, BODY, poster0, &cred, n0, ts ^ 1),
            ] {
                assert_eq!(got, RejectReason::BadSignature);
            }
            // The host's case is not part of it (lower-cased)
            let lower = PosterCliRequest::new(
                PosterRoute::Post,
                RequestTarget {
                    host: "subliminal.technology",
                    path_and_query: p,
                },
                BODY,
                poster0,
                &cred,
                n0,
                ts,
            )
            .unwrap();
            assert!(verify(&key, RP_ID, &lower, &assertion).is_ok());

            // The assertion naming another credential or nonce than the
            // request is refused before the signature
            let mut a = assertion.clone();
            a.credential_id = other_cred.clone();
            assert_eq!(
                reason(verify(&key, RP_ID, &request, &a)),
                RejectReason::OtherCredential
            );
            let mut a = assertion.clone();
            a.request_nonce = nonce;
            assert_eq!(
                reason(verify(&key, RP_ID, &request, &a)),
                RejectReason::OtherNonce
            );

            // Each bit of the authenticator data's flags and counter
            for byte in 32..37 {
                for bit in 0..8 {
                    let mut d =
                        assertion.authenticator_data.as_bytes().to_vec();
                    d[byte] ^= 1 << bit;
                    let mut a = assertion.clone();
                    a.authenticator_data =
                        AuthenticatorData::try_from(d).unwrap();
                    assert!(
                        verify(&key, RP_ID, &request, &a).is_err(),
                        "{byte} {bit}"
                    );
                }
            }
            // A bit of the signature, anywhere
            for at in [0, 10, assertion.signature.as_bytes().len() - 1] {
                let mut s = assertion.signature.as_bytes().to_vec();
                s[at] ^= 0x01;
                let mut a = assertion.clone();
                a.signature = PasskeySignature::try_from(s).unwrap();
                assert!(verify(&key, RP_ID, &request, &a).is_err(), "{at}");
            }
            // Another key of the same algorithm
            let other = SoftSecurityKey::new(soft.algorithm(), 3).public_key();
            assert_eq!(
                reason(verify(&other, RP_ID, &request, &assertion)),
                RejectReason::BadSignature
            );
        }
    }

    /// The check-window body end to end, as the CLI sends it and the
    /// server reads it: the envelope parsed, the preimage rebuilt from the
    /// route, the target and `SignedAction::OpenCheckWindow`'s bytes
    #[test]
    fn a_check_window_body_end_to_end() {
        use crate::operator::PosterCheckWindowRequest;
        use crate::requests::{NoParams, Proof};
        let cred = credential();
        let poster: AgentId = POSTER.parse().unwrap();
        let target = RequestTarget {
            host: "subliminal.technology",
            path_and_query: "/agora/api/poster/check-window",
        };
        let action = super::super::super::SignedAction::OpenCheckWindow {}
            .canonical_bytes();
        assert_eq!(action, br#"{"action":"open_check_window"}"#);
        let soft = SoftSecurityKey::es256(11);
        let sent = {
            let request = PosterCliRequest::new(
                PosterRoute::OpenCheckWindow,
                target,
                &action,
                poster,
                &cred,
                RequestNonce::from(NONCE),
                1_761_782_400,
            )
            .unwrap();
            PosterCheckWindowRequest {
                agent_id: poster,
                payload: NoParams {},
                proof: Proof::Assertion(soft.assert(
                    &request,
                    UP | AuthenticatorData::UV,
                    40,
                )),
                timestamp: 1_761_782_400,
            }
        };
        let body = serde_json::to_string(&sent).unwrap();
        let got: PosterCheckWindowRequest =
            serde_json::from_str(&body).unwrap();
        let Proof::Assertion(assertion) = &got.proof else {
            panic!("an assertion");
        };
        let route = PosterRoute::find(
            super::super::HttpMethod::Post,
            target.path_and_query,
        )
        .unwrap();
        let rebuilt = PosterCliRequest::new(
            route,
            target,
            &action,
            got.agent_id,
            &assertion.credential_id,
            assertion.request_nonce,
            got.timestamp,
        )
        .unwrap();
        let verified =
            verify(&soft.public_key(), RP_ID, &rebuilt, assertion).unwrap();
        assert_eq!(verified.admit(route.class()), Ok(()));
        assert_eq!(verified.sign_count(), 40);
        // Without the PIN, refused as an open by its flags, after verifying
        let touch_only = soft.assert(&rebuilt, UP, 41);
        let verified =
            verify(&soft.public_key(), RP_ID, &rebuilt, &touch_only).unwrap();
        assert_eq!(
            verified.admit(route.class()),
            Err(crate::errors::RefusalCode::VerificationNeeded)
        );
    }

    /// The rejection's text says nothing of why
    #[test]
    fn the_rejection_is_opaque() {
        for reason in [
            RejectReason::RpIdHash,
            RejectReason::BadSignature,
            RejectReason::AuthenticatorDataLength { got: 38 },
        ] {
            let e = AssertionRejected::from(reason);
            assert_eq!(e.to_string(), "the assertion did not verify");
            assert_eq!(
                format!("{e:?}"),
                "AssertionRejected(\"the assertion did not verify\")"
            );
            assert_eq!(
                format!("{:?}", Err::<(), _>(e)),
                "Err(AssertionRejected(\"the assertion did not verify\"))"
            );
            assert_eq!(e.reason(), reason);
            assert!(!reason.to_string().is_empty());
            assert!(
                reason
                    .as_str()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_')
            );
        }
    }

    /// The soft key: the same seed makes the same key, its assertions
    /// verify in both algorithms, and its ES256 signatures come with both
    /// high and low `s`, as a real key's do
    #[test]
    fn the_soft_key() {
        assert_eq!(
            SoftSecurityKey::es256(5).public_key(),
            SoftSecurityKey::es256(5).public_key()
        );
        assert_ne!(
            SoftSecurityKey::es256(5).public_key(),
            SoftSecurityKey::es256(6).public_key()
        );
        assert_eq!(SoftSecurityKey::ed25519(5).es256_point(), None);
        let cred = credential();
        let request = post(&cred);
        let (mut high, mut low, mut odd, mut even) = (0, 0, 0, 0);
        for seed in 0..32 {
            let soft = SoftSecurityKey::es256(seed);
            let (x, y) = soft.es256_point().unwrap();
            let y_is_odd = y[31] & 1 == 1;
            if y_is_odd {
                odd += 1
            } else {
                even += 1
            }
            assert_eq!(
                PasskeyPublicKey::es256(&x, &y).unwrap(),
                soft.public_key()
            );
            assert_eq!(
                PasskeyPublicKey::es256_compressed(&x, y_is_odd).unwrap(),
                soft.public_key()
            );
            let assertion = soft.assert(
                &request,
                UP | AuthenticatorData::UV,
                seed as u32 + 1,
            );
            let r_s = crate::operator_signer::ecdsa_der::ecdsa_from_der::<32>(
                assertion.signature.as_bytes(),
            )
            .unwrap();
            let s = p256::ecdsa::Signature::from_slice(&r_s).unwrap();
            if s.normalize_s() == s {
                low += 1
            } else {
                high += 1
            }
            let verified =
                verify(&soft.public_key(), RP_ID, &request, &assertion)
                    .unwrap();
            assert_eq!(verified.sign_count(), seed as u32 + 1);
            assert_eq!(verified.admit(RequestClass::Open), Ok(()));
        }
        assert!(high > 0 && low > 0 && odd > 0 && even > 0);
        // For another RP ID, refused here
        let soft = SoftSecurityKey::ed25519(7);
        let a = soft.assert_for("agora.example", &request, UP, 1);
        assert_eq!(
            reason(verify(&soft.public_key(), RP_ID, &request, &a)),
            RejectReason::RpIdHash
        );
        assert!(
            verify(&soft.public_key(), "agora.example", &request, &a).is_ok()
        );
    }

    /// A stored record verifies offline against the key; a record whose
    /// preimage was changed does not, nor does its public form under
    /// another key
    #[test]
    fn a_stored_record_verifies_offline() {
        use crate::operator::PosterAssertionRecord;
        let cred = credential();
        let request = post(&cred);
        for soft in [SoftSecurityKey::es256(8), SoftSecurityKey::ed25519(8)] {
            let assertion = soft.assert(&request, UP, 3);
            let record =
                PosterAssertionRecord::new(&request, assertion).unwrap();
            let stored: PosterAssertionRecord =
                serde_json::from_value(serde_json::to_value(&record).unwrap())
                    .unwrap();
            assert_eq!(
                stored
                    .verify(&soft.public_key(), RP_ID)
                    .unwrap()
                    .sign_count(),
                3
            );
            assert!(stored.public().verify(&soft.public_key(), RP_ID).is_ok());
            assert_eq!(
                reason(stored.verify(
                    &SoftSecurityKey::new(soft.algorithm(), 9).public_key(),
                    RP_ID
                )),
                RejectReason::BadSignature
            );
            let mut json = serde_json::to_value(&record).unwrap();
            let preimage = json["preimage"]
                .as_str()
                .unwrap()
                .replace("1761782400", "1761782401");
            json["preimage"] = preimage.into();
            let changed: PosterAssertionRecord =
                serde_json::from_value(json).unwrap();
            assert_eq!(
                reason(changed.verify(&soft.public_key(), RP_ID)),
                RejectReason::PreimageMismatch
            );
        }
    }

    /// A `poster_signed` entry with a target (0.175) keeps a record that
    /// verifies offline, stored and public, and its public form has no
    /// target
    #[test]
    fn a_record_with_a_target_still_verifies_offline() {
        use crate::ids::MessageId;
        use crate::operator::{OperatorActionDetail, PosterTarget};
        let cred = credential();
        let request = PosterCliRequest::new(
            PosterRoute::Message,
            RequestTarget {
                host: "subliminal.technology",
                path_and_query: "/agora/api/social/messages",
            },
            br#"{"to":"ada","body":"hi"}"#,
            POSTER.parse().unwrap(),
            &cred,
            RequestNonce::from(NONCE),
            1_761_782_400,
        )
        .unwrap();
        let soft = SoftSecurityKey::es256(11);
        let detail = OperatorActionDetail::poster_signed(
            &request,
            crate::ids::OperatorPasskeyId::new(),
            None,
            Some(PosterTarget::Message {
                message: MessageId::new(),
            }),
            soft.assert(&request, UP, 4),
        )
        .unwrap();
        let stored: OperatorActionDetail =
            serde_json::from_value(serde_json::to_value(&detail).unwrap())
                .unwrap();
        for form in [stored.clone(), stored.public()] {
            let OperatorActionDetail::PosterSigned {
                assertion, target, ..
            } = &form
            else {
                unreachable!()
            };
            assert_eq!(target.is_some(), form == stored);
            assert_eq!(
                assertion
                    .verify(&soft.public_key(), RP_ID)
                    .unwrap()
                    .sign_count(),
                4
            );
        }
    }

    /// A stored record's credential and nonce are its preimage's: rewrite
    /// either and it no longer verifies. The public form, which keeps no
    /// preimage, proves only that the key signed the hash, so a rewritten
    /// credential there still verifies (as documented)
    #[test]
    fn a_stored_record_is_bound_to_its_preimage() {
        use crate::operator::PosterAssertionRecord;
        let cred = credential();
        let request = post(&cred);
        let soft = SoftSecurityKey::es256(8);
        let record =
            PosterAssertionRecord::new(&request, soft.assert(&request, UP, 3))
                .unwrap();
        let json = serde_json::to_value(&record).unwrap();
        assert!(record.verify(&soft.public_key(), RP_ID).is_ok());
        let with = |field: &str, value: String| {
            let mut json = json.clone();
            json[field] = value.into();
            serde_json::from_value::<PosterAssertionRecord>(json).unwrap()
        };
        let other_cred = with("credential_id", "ff".repeat(32));
        assert_eq!(
            reason(other_cred.verify(&soft.public_key(), RP_ID)),
            RejectReason::RecordNotItsPreimage
        );
        let other_nonce = with("request_nonce", "ee".repeat(16));
        assert_eq!(
            reason(other_nonce.verify(&soft.public_key(), RP_ID)),
            RejectReason::RecordNotItsPreimage
        );
        // A preimage kept without its nonce
        let mut no_nonce = json.clone();
        no_nonce.as_object_mut().unwrap().remove("request_nonce");
        let no_nonce: PosterAssertionRecord =
            serde_json::from_value(no_nonce).unwrap();
        assert_eq!(
            reason(no_nonce.verify(&soft.public_key(), RP_ID)),
            RejectReason::RecordNotItsPreimage
        );
        // The public form carries no binding
        assert!(
            other_cred
                .public()
                .verify(&soft.public_key(), RP_ID)
                .is_ok()
        );
    }

    /// Every small-order Ed25519 encoding (the 8 canonical and the 6
    /// non-canonical ones, "Taming the many EdDSAs") is refused as a key
    #[test]
    fn ed25519_small_order_keys_are_refused() {
        let encodings = [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ];
        for k in encodings {
            assert_eq!(
                PasskeyPublicKey::ed25519(&hex32(k)),
                Err(KeyError::InvalidEd25519Point),
                "{k}"
            );
        }
    }

    /// A signature whose R is the identity, made by the key's holder
    /// (`s = H(R ‖ A ‖ M)·a`): cofactorless `verify` takes it, and the
    /// strict check this verifier uses must not
    #[test]
    fn ed25519_identity_r_is_refused() {
        use curve25519_dalek::scalar::Scalar;
        use sha2::Sha512;
        let sk = crate::crypto::SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let key = PasskeyPublicKey::ed25519(vk.as_bytes()).unwrap();
        let cred = credential();
        let request = post(&cred);
        let hash = request.client_data_hash().unwrap();
        let data = SoftSecurityKey::authenticator_data(RP_ID, UP, 5);
        let mut message = data.as_bytes().to_vec();
        message.extend_from_slice(&hash);
        let mut r = [0u8; 32];
        r[0] = 1;
        let wide: [u8; 64] = Sha512::new()
            .chain_update(r)
            .chain_update(vk.as_bytes())
            .chain_update(&message)
            .finalize()
            .into();
        let s = Scalar::from_bytes_mod_order_wide(&wide) * sk.to_scalar();
        let sig: [u8; 64] = [r, s.to_bytes()].concat().try_into().unwrap();
        {
            use ed25519_dalek::Verifier;
            assert!(
                vk.verify(
                    &message,
                    &crate::crypto::Signature::from_bytes(&sig)
                )
                .is_ok(),
                "the lax check takes it, or this test shows nothing"
            );
        }
        let signature = PasskeySignature::try_from(sig.to_vec()).unwrap();
        assert_eq!(
            reason(verify_signed(&key, RP_ID, &data, &hash, &signature)),
            RejectReason::BadSignature
        );
    }

    /// Coordinates must be below p: x + p and y + p for a small x on the
    /// curve, and p and all-ff, are refused, compressed and not. Zero is a
    /// coordinate like any other (x = 0 is on P-256), refused only where it
    /// is no point
    #[test]
    fn es256_coordinates_out_of_range_are_refused() {
        let p = hex32(
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        );
        let add_p = |v: &[u8; 32]| {
            let mut out = [0u8; 32];
            let mut carry = 0u16;
            for i in (0..32).rev() {
                let sum = u16::from(v[i]) + u16::from(p[i]) + carry;
                out[i] = sum as u8;
                carry = sum >> 8;
            }
            (carry == 0).then_some(out)
        };
        let mut found = 0;
        for small in 0u8..60 {
            let mut x = [0u8; 32];
            x[31] = small;
            for odd in [false, true] {
                let Ok(PasskeyPublicKey::Es256(k)) =
                    PasskeyPublicKey::es256_compressed(&x, odd)
                else {
                    continue;
                };
                found += 1;
                let y: [u8; 32] = k.as_sec1()[33..].try_into().unwrap();
                assert!(PasskeyPublicKey::es256(&x, &y).is_ok());
                let xp = add_p(&x).unwrap();
                assert!(PasskeyPublicKey::es256_compressed(&xp, odd).is_err());
                assert!(PasskeyPublicKey::es256(&xp, &y).is_err());
                if let Some(yp) = add_p(&y) {
                    assert!(PasskeyPublicKey::es256(&x, &yp).is_err());
                }
            }
        }
        assert!(found > 0);
        assert!(PasskeyPublicKey::es256_compressed(&[0; 32], false).is_ok());
        let (x, y) = (hex32(ES256[0].x), hex32(ES256[0].y));
        for c in [p, [0xff; 32]] {
            for odd in [false, true] {
                assert!(PasskeyPublicKey::es256_compressed(&c, odd).is_err());
            }
        }
        for c in [p, [0u8; 32], [0xff; 32]] {
            for d in [p, [0u8; 32], [0xff; 32]] {
                assert!(PasskeyPublicKey::es256(&c, &d).is_err());
            }
            assert!(PasskeyPublicKey::es256(&x, &c).is_err());
            assert!(PasskeyPublicKey::es256(&c, &y).is_err());
        }
    }

    /// COSE keys in every form agora-server stores: ES256 with both
    /// coordinates (an authenticator's own) or y's sign (RFC 9053 7.1.1,
    /// what the server writes from the library's key), and EdDSA. The
    /// bytes are written out by hand from RFC 9052's labels
    #[test]
    fn cose_keys_read() {
        for seed in 0..8 {
            let soft = SoftSecurityKey::es256(seed);
            let (x, y) = soft.es256_point().unwrap();
            let head = [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32];
            let full = [&head[..], &x, &[0x22, 0x58, 32], &y].concat();
            let sign = if y[31] & 1 == 1 { 0xf5 } else { 0xf4 };
            let compressed = [&head[..], &x, &[0x22, sign]].concat();
            assert_eq!(
                PasskeyPublicKey::from_cose(&full),
                Ok(soft.public_key())
            );
            assert_eq!(
                PasskeyPublicKey::from_cose(&compressed),
                Ok(soft.public_key())
            );
            // The other sign is the other point
            let flipped = [&head[..], &x, &[0x22, sign ^ 1]].concat();
            assert_ne!(
                PasskeyPublicKey::from_cose(&flipped).unwrap(),
                soft.public_key()
            );
            // The labels in another order are the same key
            let reordered = [
                &[0xa5, 0x22, 0x58, 32][..],
                &y,
                &[1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32],
                &x,
            ]
            .concat();
            assert_eq!(
                PasskeyPublicKey::from_cose(&reordered),
                Ok(soft.public_key())
            );
        }
        let soft = SoftSecurityKey::ed25519(3);
        let PasskeyPublicKey::Ed25519(key) = soft.public_key() else {
            unreachable!()
        };
        let ed = [
            &[0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32][..],
            key.as_bytes(),
        ]
        .concat();
        assert_eq!(PasskeyPublicKey::from_cose(&ed), Ok(soft.public_key()));
    }

    #[test]
    fn cose_keys_refused() {
        let soft = SoftSecurityKey::es256(1);
        let (x, y) = soft.es256_point().unwrap();
        let key = |head: &[u8],
                   tail: &[u8]|
         -> Result<PasskeyPublicKey, CoseKeyError> {
            PasskeyPublicKey::from_cose(&[head, &x, tail].concat())
        };
        let head = [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32];
        let y_full = [&[0x22, 0x58, 32][..], &y].concat();
        assert!(key(&head, &y_full).is_ok());
        // A byte after the map, or a map that runs out
        assert_eq!(
            key(&head, &[&y_full[..], &[0]].concat()),
            Err(CoseKeyError::NotOneItem)
        );
        assert_eq!(key(&head, &y_full[..34]), Err(CoseKeyError::NotOneItem));
        assert_eq!(
            PasskeyPublicKey::from_cose(&[0x80]),
            Err(CoseKeyError::NotAMap)
        );
        assert_eq!(
            PasskeyPublicKey::from_cose(&[]),
            Err(CoseKeyError::NotOneItem)
        );
        // A text label
        assert_eq!(
            PasskeyPublicKey::from_cose(&[0xa1, 0x61, b'a', 1]),
            Err(CoseKeyError::Label)
        );
        // kty twice (six pairs)
        let twice = [
            &[0xa6, 1, 2, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32][..],
            &x,
        ]
        .concat();
        assert_eq!(
            PasskeyPublicKey::from_cose(&[&twice[..], &y_full].concat()),
            Err(CoseKeyError::Duplicate { label: 1 })
        );
        // A kid (label 2) beside the rest
        let with_kid = [
            &[0xa6, 2, 0x41, 7, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32][..],
            &x,
        ]
        .concat();
        assert_eq!(
            PasskeyPublicKey::from_cose(&[&with_kid[..], &y_full].concat()),
            Err(CoseKeyError::UnknownLabel { label: 2 })
        );
        // No y; no alg
        assert_eq!(
            PasskeyPublicKey::from_cose(
                &[&[0xa4, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32][..], &x]
                    .concat()
            ),
            Err(CoseKeyError::Missing { label: -3 })
        );
        assert_eq!(
            PasskeyPublicKey::from_cose(
                &[&[0xa4, 1, 2, 0x20, 1, 0x21, 0x58, 32][..], &x, &y_full]
                    .concat()
            ),
            Err(CoseKeyError::Missing { label: 3 })
        );
        // ES384 (-35, curve 2), and RS256 (-257): not read
        assert_eq!(
            key(&[0xa5, 1, 2, 3, 0x38, 34, 0x20, 2, 0x21, 0x58, 32], &y_full),
            Err(CoseKeyError::Unsupported {
                kty: 2,
                alg: -35,
                crv: 2
            })
        );
        // ES256 on another curve's number
        assert_eq!(
            key(&[0xa5, 1, 2, 3, 0x26, 0x20, 2, 0x21, 0x58, 32], &y_full),
            Err(CoseKeyError::Unsupported {
                kty: 2,
                alg: -7,
                crv: 2
            })
        );
        // y of 31 bytes; y a text string; x of 33
        assert_eq!(
            key(&head, &[&[0x22, 0x58, 31][..], &y[..31]].concat()),
            Err(CoseKeyError::Value { label: -3 })
        );
        assert_eq!(
            key(&head, &[0x22, 0x61, b'y']),
            Err(CoseKeyError::Value { label: -3 })
        );
        assert_eq!(
            PasskeyPublicKey::from_cose(
                &[
                    &[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 33, 0][..],
                    &x,
                    &y_full
                ]
                .concat()
            ),
            Err(CoseKeyError::Value { label: -2 })
        );
        // A point off the curve
        let mut off = y;
        off[31] ^= 1;
        assert_eq!(
            key(&head, &[&[0x22, 0x58, 32][..], &off].concat()),
            Err(CoseKeyError::Key(KeyError::InvalidP256Point))
        );
        // EdDSA with a y, and with a small-order point
        let ed = [0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32];
        let mut small = [0u8; 32];
        small[0] = 1;
        assert_eq!(
            PasskeyPublicKey::from_cose(&[&ed[..], &small].concat()),
            Err(CoseKeyError::Key(KeyError::InvalidEd25519Point))
        );
        let mut ed_y = ed;
        ed_y[0] = 0xa5;
        assert_eq!(
            PasskeyPublicKey::from_cose(
                &[&ed_y[..], &x, &[0x22, 0xf4]].concat()
            ),
            Err(CoseKeyError::UnknownLabel { label: -3 })
        );
        // Nested too deep for a key
        let deep = [&[0xa1, 1][..], &[0x81; 20], &[0]].concat();
        assert_eq!(
            PasskeyPublicKey::from_cose(&deep),
            Err(CoseKeyError::NotOneItem)
        );
    }

    /// Labels and integers in a longer CBOR head than they need (`1` as
    /// `0x18 0x01`, `-1` as `0x38 0x00`) are read as their value: accepted,
    /// as CTAP2's canonical form is not required of a stored key. Pinned so
    /// a change is a decision. A duplicate hidden that way is still one
    #[test]
    fn cose_non_minimal_heads_are_read_as_their_value() {
        let soft = SoftSecurityKey::es256(1);
        let (x, y) = soft.es256_point().unwrap();
        let tail = [&[0x22, 0x58, 32][..], &y].concat();
        let long = [
            &[0xa5, 0x18, 1, 0x18, 2, 3, 0x26, 0x38, 0, 1, 0x21, 0x58, 32][..],
            &x,
            &tail,
        ]
        .concat();
        assert_eq!(PasskeyPublicKey::from_cose(&long), Ok(soft.public_key()));
        let twice = [
            &[0xa6, 1, 2, 0x18, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32][..],
            &x,
            &tail,
        ]
        .concat();
        assert_eq!(
            PasskeyPublicKey::from_cose(&twice),
            Err(CoseKeyError::Duplicate { label: 1 })
        );
    }
}
