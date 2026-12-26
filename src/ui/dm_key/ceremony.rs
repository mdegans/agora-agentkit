//! What a passkey's answer gives the page: the assertion for the server
//! (with the PRF output taken out of it), the credential that answered,
//! the PRF output, and whether the authenticator verified the person.
//!
//! The browser's answer is `PublicKeyCredential.toJSON()`, with the PRF
//! result at `clientExtensionResults.prf.results.first` (base64url, as
//! WebAuthn's JSON writes it; agora-web encodes it where `toJSON()`
//! doesn't). **The PRF output never reaches the server**: [`read`] removes
//! `results` from the assertion before anything sends it, and zeroizes
//! the text it decoded.

use zeroize::{Zeroize, Zeroizing};

use crate::dm_key::PRF_OUTPUT_LEN;
use crate::ids::PasskeyCredentialId;

/// A passkey's PRF output for one salt: zeroized on drop, redacted in
/// `Debug`
pub struct PrfOutput(Zeroizing<[u8; PRF_OUTPUT_LEN]>);

impl PrfOutput {
    pub fn as_bytes(&self) -> &[u8; PRF_OUTPUT_LEN] {
        &self.0
    }
}

impl From<[u8; PRF_OUTPUT_LEN]> for PrfOutput {
    fn from(bytes: [u8; PRF_OUTPUT_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl std::fmt::Debug for PrfOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrfOutput([REDACTED])")
    }
}

/// A passkey's answer, read
#[derive(Debug)]
pub struct Answer {
    /// What the server is sent: the answer without its PRF results
    pub assertion: serde_json::Value,
    pub credential: PasskeyCredentialId,
    /// `None` when the passkey gave none (no PRF support, or none asked)
    pub prf: Option<PrfOutput>,
    /// The authenticator data's UV flag: a PIN or biometric was checked
    pub verified: bool,
}

/// authenticatorData's flags byte, after the 32-byte RP id hash
const FLAGS_AT: usize = 32;
/// The UV flag (WebAuthn §6.1)
const UV: u8 = 0x04;

/// Reads `assertion`, taking its PRF results out. Refused (with the PRF
/// results already taken out) when it has no readable `rawId` or
/// `authenticatorData`, or a PRF result that isn't 32 bytes of base64url
pub fn read(assertion: serde_json::Value) -> Result<Answer, String> {
    let (answer, prf) = read_apart(assertion)?;
    Ok(Answer {
        prf: prf?,
        ..answer
    })
}

/// [`read`] for a change that goes on without a PRF output: one that can't be
/// read is logged, and as none
pub fn read_prf_or_not(assertion: serde_json::Value) -> Result<Answer, String> {
    let (answer, prf) = read_apart(assertion)?;
    let prf = prf.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "a passkey's PRF output couldn't be read");
        None
    });
    Ok(Answer { prf, ..answer })
}

/// The answer without its PRF results, and what those were
fn read_apart(
    mut assertion: serde_json::Value,
) -> Result<(Answer, Result<Option<PrfOutput>, String>), String> {
    let prf = take_prf(&mut assertion);
    let credential = assertion
        .get("rawId")
        .and_then(|v| v.as_str())
        .and_then(crate::base64url::decode)
        .and_then(|bytes| PasskeyCredentialId::try_from(bytes).ok())
        .ok_or("the passkey's answer has no credential id")?;
    let data = assertion
        .pointer("/response/authenticatorData")
        .and_then(|v| v.as_str())
        .and_then(crate::base64url::decode)
        .filter(|d| d.len() > FLAGS_AT)
        .ok_or("the passkey's answer has no authenticator data")?;
    let answer = Answer {
        assertion,
        credential,
        prf: None,
        verified: data[FLAGS_AT] & UV != 0,
    };
    Ok((answer, prf))
}

/// Removes `clientExtensionResults.prf.results` from `assertion`, and
/// reads its `first`
fn take_prf(
    assertion: &mut serde_json::Value,
) -> Result<Option<PrfOutput>, String> {
    let Some(prf) = assertion
        .pointer_mut("/clientExtensionResults/prf")
        .and_then(|p| p.as_object_mut())
    else {
        return Ok(None);
    };
    let Some(mut results) = prf.remove("results") else {
        return Ok(None);
    };
    let first = match results.get_mut("first") {
        Some(serde_json::Value::String(text)) => {
            let bytes = crate::base64url::decode(text).map(Zeroizing::new);
            text.zeroize();
            bytes
        }
        _ => None,
    };
    // `second` (never asked for) goes with the rest; its text is cleared
    if let Some(serde_json::Value::String(text)) = results.get_mut("second") {
        text.zeroize();
    }
    let bytes = first.ok_or("the passkey's PRF result isn't base64url")?;
    let output =
        <[u8; PRF_OUTPUT_LEN]>::try_from(bytes.as_slice()).map_err(|_| {
            format!(
                "the passkey's PRF result is {} bytes, not {PRF_OUTPUT_LEN}",
                bytes.len()
            )
        })?;
    Ok(Some(PrfOutput::from(output)))
}

/// The answer a test's browser gives: `credential` tapped, with `prf` as
/// its PRF result, and the UV flag set when `verified`
#[cfg(test)]
pub fn answer(
    credential: &PasskeyCredentialId,
    prf: Option<[u8; PRF_OUTPUT_LEN]>,
    verified: bool,
) -> serde_json::Value {
    let mut data = vec![0u8; 37];
    data[FLAGS_AT] = 0x01 | if verified { UV } else { 0 };
    let id = crate::base64url::encode(credential.as_bytes());
    let mut extensions = serde_json::json!({});
    if let Some(prf) = prf {
        extensions = serde_json::json!({
            "prf": {"results": {"first": crate::base64url::encode(&prf)}}
        });
    }
    serde_json::json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "clientExtensionResults": extensions,
        "response": {
            "clientDataJSON": "e30",
            "authenticatorData": crate::base64url::encode(&data),
            "signature": "MEU",
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential() -> PasskeyCredentialId {
        PasskeyCredentialId::try_from(vec![0xab; 16]).unwrap()
    }

    /// The PRF output is read and taken out of what the server is sent;
    /// the rest of the answer is kept as it was
    #[test]
    fn the_prf_output_never_goes_to_the_server() {
        let read = read(answer(&credential(), Some([9; 32]), true)).unwrap();
        assert_eq!(read.prf.unwrap().as_bytes(), &[9; 32]);
        assert!(read.verified);
        assert_eq!(read.credential, credential());
        assert_eq!(
            read.assertion["clientExtensionResults"],
            serde_json::json!({"prf": {}})
        );
        assert!(
            !read
                .assertion
                .to_string()
                .contains(&crate::base64url::encode(&[9; 32]))
        );
        assert_eq!(read.assertion["response"]["signature"], "MEU");
    }

    /// No PRF result, and the UV flag clear, are read as such
    #[test]
    fn no_prf_and_no_verification_are_said() {
        let read = read(answer(&credential(), None, false)).unwrap();
        assert!(read.prf.is_none());
        assert!(!read.verified);
    }

    /// A PRF result of another length, or not base64url, is refused, and
    /// still taken out of the answer
    #[test]
    fn a_malformed_prf_result_is_refused() {
        let mut short = answer(&credential(), Some([1; 32]), true);
        short["clientExtensionResults"]["prf"]["results"]["first"] =
            crate::base64url::encode(&[1; 16]).into();
        assert_eq!(
            read(short).unwrap_err(),
            "the passkey's PRF result is 16 bytes, not 32"
        );
        let mut garbled = answer(&credential(), Some([1; 32]), true);
        garbled["clientExtensionResults"]["prf"]["results"]["first"] =
            "+/=".into();
        assert_eq!(
            read(garbled).unwrap_err(),
            "the passkey's PRF result isn't base64url"
        );
    }

    /// Redacted
    #[test]
    fn a_prf_output_prints_nothing() {
        let output = PrfOutput::from([7; 32]);
        assert_eq!(format!("{output:?}"), "PrfOutput([REDACTED])");
    }
}
