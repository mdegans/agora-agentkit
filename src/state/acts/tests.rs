use super::*;
use crate::crypto::{Signer as _, SigningKey, signing_key_from_bytes};
use crate::state::chain::{
    BlobEncoding, BlobRef, STATE_ENTRY_VERSION, StateEntry,
};
use serde_json::json;
use uuid::Uuid;

#[cfg(feature = "sealed-state")]
mod line;

const VECTOR: &str = include_str!("../../../vectors/state_acts/v1.json");

fn agent() -> AgentId {
    AgentId::from(Uuid::from_u128(0x7c9e6679_7425_40de_944b_e07fc1f90ae7))
}

fn operator() -> OperatorId {
    OperatorId::from(Uuid::from_u128(0x34fb8f2e_0710_43c0_b592_a396969f1667))
}

fn operator_key() -> SigningKey {
    signing_key_from_bytes(&[0x41; 32])
}

fn hash(n: u8) -> Sha256Hex {
    Sha256Hex::from([n; 32])
}

fn act(deed: Deed, reason: &str) -> StateAct {
    StateAct {
        agora_state_act: ACT_VERSION,
        agent_id: agent(),
        operator_id: operator(),
        signed_at: 1_798_675_200,
        deed,
        reason: ActReason::new(reason).unwrap(),
    }
}

/// Signed by a key file
fn by_key(act: StateAct) -> SignedStateAct {
    let key = operator_key();
    let signature =
        OperatorSignature::Ed25519(key.sign(&act.signing_bytes())).into();
    act.signed(ActProof::Key {
        public_key: OperatorPublicKey::Ed25519(key.verifying_key()),
        signature,
    })
    .unwrap()
}

/// An erase of `versions` of `agent`'s, signed
#[cfg(feature = "sealed-state")]
pub(in crate::state) fn erase_of(
    agent_id: AgentId,
    versions: Vec<Sha256Hex>,
) -> SignedStateAct {
    by_key(StateAct {
        agent_id,
        ..act(Deed::Erase { versions }, "Because.")
    })
}

fn erase() -> StateAct {
    act(
        Deed::Erase {
            versions: vec![hash(1), hash(2)],
        },
        "Someone's phone number was in it.\nThey asked for it to go: é.",
    )
}

fn bring_back() -> StateAct {
    act(
        Deed::BringBack {
            version: hash(1),
            after: hash(9),
        },
        "A post told you to do something, and you took it for your own plan.",
    )
}

/// A touch (or none) of a soft security key over the act's bytes
#[cfg(feature = "p256")]
fn passkey_proof(
    key: &crate::fixtures::security_key::SoftSecurityKey,
    act: &StateAct,
    flags: u8,
) -> ActProof {
    use crate::fixtures::security_key::RP_ID;
    use crate::signing::poster_cli::PasskeyPublicKey;
    let digest: [u8; 32] = Sha256::digest(act.signing_bytes()).into();
    let (authenticator_data, signature) =
        key.get_assertion(RP_ID, &digest, flags, 7);
    ActProof::Passkey {
        public_key: match key.public_key() {
            PasskeyPublicKey::Es256(k) => OperatorPublicKey::EcdsaP256(k),
            PasskeyPublicKey::Ed25519(k) => OperatorPublicKey::Ed25519(k),
        },
        authenticator_data,
        signature,
    }
}

fn entry(
    kind: StateEntryKind,
    target: Option<Sha256Hex>,
    prev: Sha256Hex,
) -> StateEntry {
    StateEntry {
        agora_state_entry: STATE_ENTRY_VERSION,
        agent_id: agent(),
        seq: 5,
        created_at: 0,
        state_at: 0,
        kind,
        prev_hash: Some(prev),
        merged_from: vec![],
        blob: Some(BlobRef {
            sha256: hash(0xb),
            size_bytes: 1,
            encoding: BlobEncoding::Keyframe,
        }),
        target,
        key_gen: 0,
    }
}

/// The documented layout, field by field, written out by hand
#[test]
fn the_signed_bytes_are_as_documented() {
    let a = erase();
    let mut want = b"agora/state-act/v1".to_vec();
    want.extend(agent().as_uuid().as_bytes());
    want.extend(operator().as_uuid().as_bytes());
    want.extend(1_798_675_200i64.to_le_bytes());
    want.push(1);
    want.extend(2u32.to_le_bytes());
    want.extend([1; 32]);
    want.extend([2; 32]);
    want.extend((a.reason.as_str().len() as u32).to_le_bytes());
    want.extend(a.reason.as_str().as_bytes());
    assert_eq!(*a.signing_bytes(), want);
    let b = bring_back();
    let bytes = b.signing_bytes();
    assert_eq!(bytes[58], 2);
    assert_eq!(&bytes[59..91], &[1; 32]);
    assert_eq!(&bytes[91..123], &[9; 32]);
    assert_eq!(bytes.len(), 123 + 4 + b.reason.as_str().len());
}

#[test]
fn a_signature_covers_every_field() {
    let signed = by_key(erase());
    signed.verify().unwrap();
    type Change = fn(&mut StateAct);
    let changes: [Change; 5] = [
        |a| a.agent_id = AgentId::new(),
        |a| a.operator_id = OperatorId::from(Uuid::from_u128(1)),
        |a| a.signed_at += 1,
        |a| {
            a.deed = Deed::Erase {
                versions: vec![hash(1)],
            }
        },
        |a| a.reason = ActReason::new("Another reason.").unwrap(),
    ];
    for change in changes {
        let mut other = signed.clone();
        change(&mut other.act);
        assert!(matches!(other.verify(), Err(ActError::Signature(_))));
    }
    // Not over a passkey's message, and not by another key
    let mut other = signed.clone();
    let ActProof::Key { public_key, .. } = &mut other.proof else {
        unreachable!()
    };
    *public_key = OperatorPublicKey::Ed25519(
        signing_key_from_bytes(&[0x42; 32]).verifying_key(),
    );
    assert!(other.verify().is_err());
}

#[cfg(feature = "p256")]
#[test]
fn a_passkey_signs_with_a_touch() {
    use crate::fixtures::security_key::SoftSecurityKey;
    // Several seeds: about half of ES256's signatures have a high `s`
    let keys = (0..8)
        .map(SoftSecurityKey::es256)
        .chain([SoftSecurityKey::ed25519(1)]);
    for key in keys {
        let act = bring_back();
        let touched = passkey_proof(&key, &act, AuthenticatorData::UP);
        let signed = act.clone().signed(touched).unwrap();
        assert_eq!(signed.verify().unwrap(), signed.proof.public_key());
        assert!(matches!(
            act.clone().signed(passkey_proof(&key, &act, 0)),
            Err(ActError::NotTouched)
        ));
        let mut other = signed;
        other.act.signed_at += 1;
        assert!(matches!(other.verify(), Err(ActError::Signature(_))));
    }
}

#[test]
fn an_act_without_a_usable_reason_is_none() {
    for (reason, ok) in [
        ("", false),
        (" \n ", false),
        ("a\tb", false),
        ("a\u{0}b", false),
        ("a\nb", true),
    ] {
        assert_eq!(ActReason::new(reason).is_ok(), ok, "{reason:?}");
    }
    assert!(ActReason::new("é".repeat(REASON_MAX_CHARS)).is_ok());
    assert!(matches!(
        ActReason::new("é".repeat(REASON_MAX_CHARS + 1)),
        Err(ActError::ReasonTooLong { chars: 2_001 })
    ));
    // Nor when read back
    let mut v = serde_json::to_value(by_key(erase())).unwrap();
    v["act"]["reason"] = json!(" ");
    assert!(matches!(
        SignedStateAct::from_value(&v),
        Err(ActError::Unreadable)
    ));
}

#[test]
fn an_erase_names_some_versions_once_each() {
    let of = |versions: Vec<Sha256Hex>| {
        act(Deed::Erase { versions }, "Because.").check()
    };
    assert!(matches!(of(vec![]), Err(ActError::VersionCount(0))));
    assert!(matches!(
        of(vec![hash(1), hash(1)]),
        Err(ActError::VersionTwice)
    ));
    let many = |n: usize| {
        (0..n)
            .map(|i| {
                Sha256Hex::from(<[u8; 32]>::from(Sha256::digest([
                    (i >> 8) as u8,
                    i as u8,
                ])))
            })
            .collect::<Vec<_>>()
    };
    of(many(VERSIONS_MAX)).unwrap();
    assert!(matches!(
        of(many(VERSIONS_MAX + 1)),
        Err(ActError::VersionCount(257))
    ));
}

#[test]
fn an_act_fits_only_its_own_entry() {
    use StateEntryKind as K;
    let e = by_key(erase());
    let b = by_key(bring_back());
    e.fits(&entry(K::Deleted, Some(hash(2)), hash(9))).unwrap();
    b.fits(&entry(K::Snapshot, Some(hash(1)), hash(9))).unwrap();
    assert!(matches!(
        e.fits(&entry(K::Deleted, Some(hash(3)), hash(9))),
        Err(ActError::AnotherVersion)
    ));
    // The same bringing back can't be used again further along
    assert!(matches!(
        b.fits(&entry(K::Snapshot, Some(hash(1)), hash(8))),
        Err(ActError::AnotherPlace)
    ));
    for (act, kind) in [
        (&e, K::Snapshot),
        (&b, K::Deleted),
        (&e, K::Reencoded),
        (&b, K::Reencoded),
    ] {
        assert!(matches!(
            act.fits(&entry(kind, Some(hash(1)), hash(9))),
            Err(ActError::AnotherDeed)
        ));
    }
    let mut others = entry(K::Deleted, Some(hash(2)), hash(9));
    others.agent_id = AgentId::new();
    assert!(matches!(e.fits(&others), Err(ActError::AnotherAgent)));
}

#[test]
fn what_cannot_be_read_says_so_without_its_content() {
    let signed = by_key(erase());
    let back = SignedStateAct::from_plaintext(&signed.plaintext()).unwrap();
    assert_eq!(back, signed);
    // A later version is told from a broken one
    let mut v = serde_json::to_value(&signed).unwrap();
    v["act"]["agora_state_act"] = json!(2);
    v["act"]["more"] = json!(true);
    assert!(matches!(
        SignedStateAct::from_value(&v),
        Err(ActError::UnknownVersion(2))
    ));
    // Nothing unsigned rides along
    let mut v = serde_json::to_value(&signed).unwrap();
    v["act"]["more"] = json!("phone number");
    let e = SignedStateAct::from_value(&v).unwrap_err();
    assert!(!format!("{e} {e:?}").contains("phone"));
    let shown = format!("{signed:?}");
    assert!(!shown.contains("phone"), "{shown}");
}

#[cfg(feature = "sealed-state-types")]
/// The act a runner can make that seals largest is far within what the
/// server takes for a tombstone
#[test]
fn the_largest_act_fits_the_sealed_limit() {
    use crate::limits::state_act::TOMBSTONE_MAX_SEALED_BYTES;
    use crate::state::crypto::{SEALED_OVERHEAD, bucket};
    let versions = (0..VERSIONS_MAX)
        .map(|i| {
            Sha256Hex::from(<[u8; 32]>::from(Sha256::digest(
                (i as u64).to_le_bytes(),
            )))
        })
        .collect();
    let signed = by_key(act(
        Deed::Erase { versions },
        &"\u{1F512}".repeat(REASON_MAX_CHARS),
    ));
    let bare = signed.plaintext().len();
    assert!(bare < 32 * 1024, "{bare}");
    // Uncompressed, so whatever compression makes of it
    let sealed = (bucket(bare + 1024) as u64) + SEALED_OVERHEAD;
    assert!(sealed <= TOMBSTONE_MAX_SEALED_BYTES, "{sealed}");
}

/// Every act of the vectors, as the bytes stored
#[test]
fn the_vectors_acts_read_and_verify() {
    let file: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let acts = file["acts"].as_array().unwrap();
    assert_eq!(acts.len(), 4);
    for case in acts {
        let name = case["name"].as_str().unwrap();
        let plaintext = case["plaintext"].as_str().unwrap().as_bytes();
        let signed = SignedStateAct::from_plaintext(plaintext).unwrap();
        assert_eq!(*signed.plaintext(), plaintext, "{name}");
        assert_eq!(
            hex::encode(signed.act.signing_bytes()),
            case["signing_bytes"].as_str().unwrap(),
            "{name}"
        );
        match signed.verify() {
            Ok(_) => {}
            #[cfg(not(feature = "p256"))]
            Err(ActError::Signature(VerifyError::NotBuiltIn { .. })) => {}
            Err(e) => panic!("{name}: {e}"),
        }
    }
}

/// The vectors' acts, by every kind of key
#[cfg(all(feature = "p256", feature = "sealed-state"))]
fn vector_acts() -> Vec<serde_json::Value> {
    use crate::fixtures::security_key::SoftSecurityKey;
    use p256::ecdsa::signature::Signer as _;
    let piv = p256::ecdsa::SigningKey::from_slice(&[0x51; 32]).unwrap();
    let by_piv = {
        let act = erase();
        let signature: p256::ecdsa::Signature = piv.sign(&act.signing_bytes());
        let proof = ActProof::Key {
            public_key: OperatorPublicKey::EcdsaP256(
                crate::operator_signer::EcdsaP256PublicKey::from_p256(
                    piv.verifying_key(),
                ),
            ),
            signature: OperatorSignature::EcdsaP256(
                crate::operator_signer::EcdsaP256Signature::from_p256(
                    &signature,
                ),
            )
            .into(),
        };
        act.signed(proof).unwrap()
    };
    let by_passkey = |key: SoftSecurityKey| {
        let act = bring_back();
        let proof = passkey_proof(
            &key,
            &act,
            AuthenticatorData::UP | AuthenticatorData::UV,
        );
        act.signed(proof).unwrap()
    };
    [
        ("erase, Ed25519 key", by_key(erase())),
        ("erase, P-256 key", by_piv),
        (
            "bring back, ES256 passkey",
            by_passkey(SoftSecurityKey::es256(1)),
        ),
        (
            "bring back, EdDSA passkey",
            by_passkey(SoftSecurityKey::ed25519(1)),
        ),
    ]
    .into_iter()
    .map(|(name, signed)| {
        json!({
            "name": name,
            "signing_bytes": hex::encode(signed.act.signing_bytes()),
            "plaintext":
                String::from_utf8(signed.plaintext().to_vec()).unwrap(),
        })
    })
    .collect()
}
