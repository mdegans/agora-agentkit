use super::*;
use crate::crypto::{Signer as _, SigningKey, signing_key_from_bytes};
use crate::operator_signer::OperatorSignature;
use crate::state::chain::{
    BlobEncoding, BlobRef, STATE_ENTRY_VERSION, StateEntry,
};
use serde_json::json;
use uuid::Uuid;

#[cfg(feature = "sealed-state")]
mod line;

const VECTOR: &str = include_str!("../../../vectors/state_acts/v1.json");
const SALT: BindingSalt = BindingSalt::from_array([0x5a; 32]);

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

/// The website, as a runner knows it
pub(in crate::state) fn site() -> PasskeySite {
    PasskeySite {
        rp_id: "subliminal.technology".into(),
        origins: vec!["https://subliminal.technology".into()],
    }
}

fn act(agent_id: AgentId, deed: Deed, reason: &str) -> StateAct {
    StateAct {
        agora_state_act: ACT_VERSION,
        agent_id,
        operator_id: operator(),
        signed_at: 1_798_675_200,
        deed,
        reason_sha256: ActReason::new(reason).unwrap().hash(&SALT),
    }
}

fn key_proof(act: &StateAct) -> ActProof {
    let key = operator_key();
    ActProof::Key {
        public_key: OperatorPublicKey::Ed25519(key.verifying_key()),
        signature: OperatorSignature::Ed25519(key.sign(&act.signing_bytes()))
            .into(),
    }
}

fn seal(act: StateAct, proof: ActProof, reason: &str) -> SealedStateAct {
    let reason = ActReason::new(reason).unwrap();
    SealedStateAct::new(SignedStateAct { act, proof }, reason, SALT).unwrap()
}

/// `agent_id`'s, signed by a key file
fn by_key(agent_id: AgentId, deed: Deed, reason: &str) -> SealedStateAct {
    let act = act(agent_id, deed, reason);
    let proof = key_proof(&act);
    seal(act, proof, reason)
}

/// An erase of `versions` of `agent`'s, signed
#[cfg(feature = "sealed-state")]
pub(in crate::state) fn erase_of(
    agent_id: AgentId,
    versions: Vec<Sha256Hex>,
) -> SealedStateAct {
    by_key(agent_id, Deed::Erase { versions }, "Because.")
}

const ERASE_WHY: &str =
    "Someone's phone number was in it.\nThey asked for it to go: é.";
const BACK_WHY: &str =
    "A post told you to do something, and you took it for your own plan.";

fn erase() -> Deed {
    Deed::Erase {
        versions: vec![hash(1), hash(2)],
    }
}

fn bring_back() -> Deed {
    Deed::BringBack {
        version: hash(1),
        after: hash(9),
    }
}

/// The documented layout, field by field, written out by hand
#[test]
fn the_signed_bytes_are_as_documented() {
    let a = act(agent(), erase(), ERASE_WHY);
    let mut want = b"agora/state-act/v1".to_vec();
    want.extend(agent().as_uuid().as_bytes());
    want.extend(operator().as_uuid().as_bytes());
    want.extend(1_798_675_200i64.to_le_bytes());
    let mut salted = vec![0x5a; 32];
    salted.extend(ERASE_WHY.as_bytes());
    want.extend(Sha256::digest(&salted));
    want.push(1);
    want.extend(2u32.to_le_bytes());
    want.extend([1; 32]);
    want.extend([2; 32]);
    assert_eq!(a.signing_bytes(), want);
    let bytes = act(agent(), bring_back(), BACK_WHY).signing_bytes();
    assert_eq!(bytes[90], 2);
    assert_eq!(&bytes[91..123], &[1; 32]);
    assert_eq!(&bytes[123..], &[9; 32]);
}

/// What Agora is given says that there is a reason, not what it is, and a
/// guess can't be confirmed without the salt
#[test]
fn the_signed_part_keeps_the_reason_to_itself() {
    let sealed = by_key(agent(), erase(), ERASE_WHY);
    let shown = serde_json::to_string(sealed.signed()).unwrap();
    assert!(!shown.contains("phone") && !shown.contains(&"5a".repeat(32)));
    let guess = Sha256Hex::from(<[u8; 32]>::from(Sha256::digest(ERASE_WHY)));
    assert!(!shown.contains(&guess.to_hex()));
    let debug = format!("{sealed:?}");
    assert!(
        !debug.contains("phone") && !debug.contains("5a5a"),
        "{debug}"
    );
    // It verifies without either
    let back: SignedStateAct = serde_json::from_str(&shown).unwrap();
    back.verify(&site()).unwrap();
    // The same reason under another salt is another hash
    let other = BindingSalt::from_array([1; 32]);
    assert_ne!(sealed.reason().hash(&other), sealed.act().reason_sha256);
}

#[test]
fn a_signature_covers_every_field() {
    let signed = by_key(agent(), erase(), ERASE_WHY).signed().clone();
    signed.verify(&site()).unwrap();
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
        |a| a.reason_sha256 = hash(7),
    ];
    for change in changes {
        let mut other = signed.clone();
        change(&mut other.act);
        assert!(matches!(other.verify(&site()), Err(ActError::Signature(_))));
    }
    let mut other = signed.clone();
    let ActProof::Key { public_key, .. } = &mut other.proof else {
        unreachable!()
    };
    *public_key = OperatorPublicKey::Ed25519(
        signing_key_from_bytes(&[0x42; 32]).verifying_key(),
    );
    assert!(other.verify(&site()).is_err());
}

/// The reason shown is the one signed
#[test]
fn another_reason_is_refused() {
    let signed = by_key(agent(), erase(), ERASE_WHY).signed().clone();
    let other = ActReason::new("Another reason.").unwrap();
    assert_eq!(
        SealedStateAct::new(signed.clone(), other, SALT),
        Err(ActError::AnotherReason)
    );
    let mut v =
        serde_json::to_value(by_key(agent(), erase(), ERASE_WHY)).unwrap();
    v["reason"] = json!("Another reason.");
    assert_eq!(
        SealedStateAct::from_plaintext(&canonical_json(&v)),
        Err(ActError::AnotherReason)
    );
}

#[cfg(feature = "p256")]
mod passkeys {
    use super::*;
    use crate::fixtures::security_key::{RP_ID, SoftSecurityKey};
    use crate::operator_security::challenge::derived_challenge;
    use crate::signing::poster_cli::PasskeyPublicKey;

    pub const UP_UV: u8 = AuthenticatorData::UP | AuthenticatorData::UV;
    const NONCE: [u8; 16] = [0x77; 16];

    fn public(key: &SoftSecurityKey) -> OperatorPublicKey {
        match key.public_key() {
            PasskeyPublicKey::Es256(k) => OperatorPublicKey::EcdsaP256(k),
            PasskeyPublicKey::Ed25519(k) => OperatorPublicKey::Ed25519(k),
        }
    }

    /// A tap on a security key asked directly
    pub fn direct(
        key: &SoftSecurityKey,
        act: &StateAct,
        flags: u8,
        rp_id: &str,
    ) -> ActProof {
        let digest = Sha256::digest(act.signing_bytes()).into();
        let (authenticator_data, signature) =
            key.get_assertion(rp_id, &digest, flags, 7);
        ActProof::SecurityKey {
            public_key: public(key),
            authenticator_data,
            signature,
        }
    }

    /// A synced passkey's, with `extension` as its extension data
    #[cfg(feature = "sealed-state")]
    pub fn web_with(
        key: &SoftSecurityKey,
        canonical: &[u8],
        extension: &[u8],
    ) -> ActProof {
        use AuthenticatorData as D;
        let ActProof::Web {
            client_data_json,
            nonce,
            public_key,
            ..
        } = web(key, canonical, ORIGIN, UP_UV, RP_ID)
        else {
            unreachable!()
        };
        let ed = if extension.is_empty() { 0 } else { D::ED };
        let flags = UP_UV | D::BE | D::BS | ed;
        let mut data = SoftSecurityKey::authenticator_data(RP_ID, flags, 0)
            .as_bytes()
            .to_vec();
        data.extend_from_slice(extension);
        let digest = Sha256::digest(client_data_json.as_bytes()).into();
        ActProof::Web {
            signature: key.sign(&data, &digest),
            authenticator_data: data.try_into().unwrap(),
            client_data_json,
            nonce,
            public_key,
        }
    }

    /// A browser's tap for `canonical`, from a page of `origin`
    pub fn web(
        key: &SoftSecurityKey,
        canonical: &[u8],
        origin: &str,
        flags: u8,
        rp_id: &str,
    ) -> ActProof {
        let challenge = derived_challenge(&NONCE, canonical);
        let client = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": crate::base64url::encode(&challenge),
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap();
        let digest = Sha256::digest(&client).into();
        let (authenticator_data, signature) =
            key.get_assertion(rp_id, &digest, flags, 7);
        ActProof::Web {
            public_key: public(key),
            nonce: NONCE.into(),
            client_data_json: client.try_into().unwrap(),
            authenticator_data,
            signature,
        }
    }

    pub const ORIGIN: &str = "https://subliminal.technology";

    fn keys() -> impl Iterator<Item = SoftSecurityKey> {
        // About half of ES256's signatures have a high `s`
        (0..8)
            .map(SoftSecurityKey::es256)
            .chain([SoftSecurityKey::ed25519(1)])
    }

    fn verify(act: &StateAct, proof: ActProof) -> Result<(), ActError> {
        let act = act.clone();
        SignedStateAct { act, proof }.verify(&site()).map(drop)
    }

    #[test]
    fn a_passkey_signs_directly_or_in_a_browser() {
        let act = act(agent(), bring_back(), BACK_WHY);
        let canonical = act.approval().canonical_bytes();
        for key in keys() {
            let d = direct(&key, &act, UP_UV, RP_ID);
            let w = web(&key, &canonical, ORIGIN, UP_UV, RP_ID);
            for proof in [d, w] {
                verify(&act, proof.clone()).unwrap();
                let mut other = act.clone();
                other.signed_at += 1;
                assert!(matches!(
                    verify(&other, proof),
                    Err(ActError::Passkey(_))
                ));
            }
        }
    }

    /// Touched, with the PIN, for this site, on its own page, and for this
    /// act and not for something else tapped on the website
    #[test]
    fn what_a_passkey_must_have_signed() {
        let act = act(agent(), erase(), ERASE_WHY);
        let canonical = act.approval().canonical_bytes();
        let key = SoftSecurityKey::es256(3);
        let elsewhere = "example.org";
        let mut refused = vec![
            direct(&key, &act, UP_UV, elsewhere),
            web(&key, &canonical, ORIGIN, UP_UV, elsewhere),
            web(&key, &canonical, "https://example.org", UP_UV, RP_ID),
            // Another of its taps, with the same fields but its kind
            web(
                &key,
                &[&[0x18], &canonical[1..]].concat(),
                ORIGIN,
                UP_UV,
                RP_ID,
            ),
        ];
        for flags in [0, AuthenticatorData::UP, AuthenticatorData::UV] {
            refused.push(direct(&key, &act, flags, RP_ID));
            refused.push(web(&key, &canonical, ORIGIN, flags, RP_ID));
        }
        // One kind of signature passed off as the other
        if let ActProof::Web {
            public_key,
            authenticator_data,
            signature,
            ..
        } = web(&key, &canonical, ORIGIN, UP_UV, RP_ID)
        {
            refused.push(ActProof::SecurityKey {
                public_key,
                authenticator_data,
                signature,
            });
        }
        for (i, proof) in refused.into_iter().enumerate() {
            assert!(
                matches!(verify(&act, proof), Err(ActError::Passkey(_))),
                "{i}"
            );
        }
    }

    #[cfg(feature = "agora-client")]
    #[test]
    fn a_runner_knows_the_site_by_its_servers_address() {
        let url = "https://subliminal.technology/agora/".parse().unwrap();
        assert_eq!(PasskeySite::of(&url).unwrap(), site());
        let local = "http://localhost:8180/agora".parse().unwrap();
        let local = PasskeySite::of(&local).unwrap();
        assert_eq!(local.origins, ["http://localhost:8180"]);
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

#[test]
fn a_reason_can_be_seen_and_reads_as_it_is_written() {
    for blank in ["", " \n ", "\u{200B}", "\u{FEFF} \u{3164}\u{2800}\u{AD}"] {
        assert_eq!(ActReason::new(blank), Err(ActError::NoReason), "{blank:?}");
    }
    for c in [
        '\t',
        '\0',
        '\r',
        '\u{2028}',
        '\u{202E}',
        '\u{2066}',
        '\u{200F}',
        '\u{E0041}',
    ] {
        assert_eq!(
            ActReason::new(format!("a{c}b")),
            Err(ActError::ReasonCharacter(c.into())),
            "{c:?}"
        );
    }
    // A line break, any script, and emoji that are joined
    for fine in ["a\nb", "é", "سبب", "👩\u{200D}🔧\u{FE0F}"] {
        ActReason::new(fine).unwrap();
    }
    // Each list's ends, and the characters beside them
    for (list, seen) in
        [(REFUSED_IN_A_REASON, false), (INVISIBLE_IN_A_REASON, true)]
    {
        for range in list {
            for c in [*range.start(), *range.end()] {
                assert_eq!(
                    ActReason::new(c.to_string()),
                    Err(ActError::NoReason)
                );
                assert_eq!(ActReason::new(format!("a{c}")).is_ok(), seen);
            }
        }
    }
    assert!(ActReason::new("é".repeat(REASON_MAX_CHARS)).is_ok());
    assert_eq!(
        ActReason::new("é".repeat(REASON_MAX_CHARS + 1)),
        Err(ActError::ReasonTooLong { chars: 2_001 })
    );
}

/// Acts' own lists and limits, written out: what can be signed changes only
/// on purpose, and never because another part of the crate changed its mind
#[test]
fn what_can_be_signed_is_pinned() {
    let codes = |list: &[std::ops::RangeInclusive<char>]| -> Vec<(u32, u32)> {
        list.iter()
            .map(|r| (*r.start() as u32, *r.end() as u32))
            .collect()
    };
    assert_eq!(
        codes(REFUSED_IN_A_REASON),
        [
            (0x61C, 0x61C),
            (0x200E, 0x200F),
            (0x2028, 0x202E),
            (0x2066, 0x2069),
            (0xE0000, 0xE007F),
        ]
    );
    assert_eq!(
        codes(INVISIBLE_IN_A_REASON),
        [
            (0xAD, 0xAD),
            (0x34F, 0x34F),
            (0x115F, 0x1160),
            (0x17B4, 0x17B5),
            (0x180B, 0x180F),
            (0x200B, 0x200D),
            (0x2060, 0x2065),
            (0x206A, 0x206F),
            (0x2800, 0x2800),
            (0x3164, 0x3164),
            (0xFE00, 0xFE0F),
            (0xFEFF, 0xFEFF),
            (0xFFA0, 0xFFA0),
            (0xFFF0, 0xFFF8),
            (0x1BCA0, 0x1BCA3),
            (0x1D173, 0x1D17A),
            (0xE0080, 0xE0FFF),
        ]
    );
    use crate::limits::state_act::TOMBSTONE_MAX_SEALED_BYTES;
    assert_eq!(
        (REASON_MAX_CHARS, VERSIONS_MAX, TOMBSTONE_MAX_SEALED_BYTES),
        (2_000, 256, 65_536)
    );
}

/// An act somebody signed stays readable and verifiable, whatever may be
/// signed today: only what can't be decoded is refused
#[test]
fn a_stored_act_reads_whatever_it_holds() {
    let long = "x".repeat(REASON_MAX_CHARS + 1);
    let hidden = "a\u{202E}b\tc\u{E0041}";
    for (reason, shown) in [
        ("", "(nothing that can be seen)"),
        ("\u{200B}", "(nothing that can be seen)"),
        (hidden, "a\u{FFFD}b\u{FFFD}c\u{FFFD}"),
        (&long, &long),
    ] {
        let reason = ActReason(reason.into());
        let act = StateAct {
            reason_sha256: reason.hash(&SALT),
            ..act(
                agent(),
                Deed::Erase {
                    versions: many(VERSIONS_MAX + 1),
                },
                "Because.",
            )
        };
        let signed = SignedStateAct {
            proof: key_proof(&act),
            act,
        };
        assert!(
            SealedStateAct::new(signed.clone(), reason.clone(), SALT).is_err(),
            "not to be signed today"
        );
        let stored = SealedStateAct {
            signed,
            reason,
            salt: SALT,
        };
        let read = SealedStateAct::from_plaintext(&stored.plaintext()).unwrap();
        assert_eq!(read, stored);
        assert_eq!(read.reason().shown(), shown);
        read.signed().verify(&site()).unwrap();
    }
}

#[test]
fn an_erase_names_some_versions_once_each() {
    let of = |versions: Vec<Sha256Hex>| {
        act(agent(), Deed::Erase { versions }, "Because.").check()
    };
    assert_eq!(of(vec![]), Err(ActError::VersionCount(0)));
    assert_eq!(of(vec![hash(1), hash(1)]), Err(ActError::VersionTwice));
    of(many(VERSIONS_MAX)).unwrap();
    assert_eq!(of(many(VERSIONS_MAX + 1)), Err(ActError::VersionCount(257)));
}

fn many(n: usize) -> Vec<Sha256Hex> {
    (0..n as u64)
        .map(|i| <[u8; 32]>::from(Sha256::digest(i.to_le_bytes())).into())
        .collect()
}

#[test]
fn an_act_fits_only_its_own_entry() {
    use StateEntryKind as K;
    let e = by_key(agent(), erase(), ERASE_WHY).signed().clone();
    let b = by_key(agent(), bring_back(), BACK_WHY).signed().clone();
    e.fits(&entry(K::Deleted, Some(hash(2)), hash(9))).unwrap();
    b.fits(&entry(K::Snapshot, Some(hash(1)), hash(9))).unwrap();
    assert_eq!(
        e.fits(&entry(K::Deleted, Some(hash(3)), hash(9))),
        Err(ActError::AnotherVersion)
    );
    // The same bringing back can't be used again further along
    assert_eq!(
        b.fits(&entry(K::Snapshot, Some(hash(1)), hash(8))),
        Err(ActError::AnotherPlace)
    );
    for (act, kind) in [
        (&e, K::Snapshot),
        (&b, K::Deleted),
        (&e, K::Reencoded),
        (&b, K::Reencoded),
    ] {
        assert_eq!(
            act.fits(&entry(kind, Some(hash(1)), hash(9))),
            Err(ActError::AnotherDeed)
        );
    }
    let mut others = entry(K::Deleted, Some(hash(2)), hash(9));
    others.agent_id = AgentId::new();
    assert_eq!(e.fits(&others), Err(ActError::AnotherAgent));
}

#[test]
fn only_the_canonical_form_is_read() {
    let sealed = by_key(agent(), erase(), ERASE_WHY);
    let plaintext = sealed.plaintext();
    assert_eq!(SealedStateAct::from_plaintext(&plaintext).unwrap(), sealed);
    let text = std::str::from_utf8(&plaintext).unwrap();
    let twice = text.replacen('{', r#"{"reason":"Another.","#, 1);
    let spaced = text.replacen(':', ": ", 1);
    let escaped = text.replacen('S', r"\u0053", 1);
    for other in [twice, spaced, escaped, format!("{text}\n")] {
        assert_ne!(other, text);
        let e = SealedStateAct::from_plaintext(other.as_bytes()).unwrap_err();
        // A duplicate key is serde's to refuse where it is a field's
        assert!(
            matches!(e, ActError::NotCanonical | ActError::Unreadable),
            "{e}"
        );
    }
    let value = serde_json::to_value(&sealed).unwrap();
    let read = |v: &serde_json::Value| {
        SealedStateAct::from_plaintext(&canonical_json(v)).unwrap_err()
    };
    // A later version is told from a broken one
    let mut v = value.clone();
    v["signed"]["act"]["agora_state_act"] = json!(2);
    v["signed"]["act"]["more"] = json!(true);
    assert_eq!(read(&v), ActError::UnknownVersion(2));
    // Nothing unsigned rides along, and nothing of it is repeated
    let mut v = value;
    v["signed"]["act"]["more"] = json!("phone number");
    let e = read(&v);
    assert_eq!(e, ActError::Unreadable);
    assert!(!format!("{e} {e:?}").contains("phone"));
}

/// The act a runner can make that seals largest is within what the server
/// takes for a tombstone
#[cfg(feature = "sealed-state-types")]
#[test]
fn the_largest_act_fits_the_sealed_limit() {
    use crate::limits::state_act::TOMBSTONE_MAX_SEALED_BYTES;
    use crate::state::crypto::{SEALED_OVERHEAD, bucket};
    let versions = many(VERSIONS_MAX);
    let why = "\u{1F512}".repeat(REASON_MAX_CHARS);
    let act = act(agent(), Deed::Erase { versions }, &why);
    let proof = ActProof::Web {
        public_key: OperatorPublicKey::Ed25519(operator_key().verifying_key()),
        nonce: [0; 16].into(),
        client_data_json: vec![1; 4096].try_into().unwrap(),
        authenticator_data: vec![1; 1024].try_into().unwrap(),
        signature: vec![1; 72].try_into().unwrap(),
    };
    let bare = seal(act, proof, &why).plaintext().len();
    assert!(bare < 48 * 1024, "{bare}");
    // Uncompressed, so whatever compression makes of it
    let sealed = (bucket(bare + 1024) as u64) + SEALED_OVERHEAD;
    assert!(sealed <= TOMBSTONE_MAX_SEALED_BYTES, "{sealed}");
}

/// Every act of the vectors, as the bytes stored. **They must go on
/// verifying**: a passkey check tightened later would leave the acts already
/// signed looking forged. If this fails, the change is wrong, not the file
#[test]
fn the_vectors_acts_read_and_verify() {
    let file: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let acts = file["acts"].as_array().unwrap();
    assert_eq!(acts.len(), 8);
    for case in acts {
        let name = case["name"].as_str().unwrap();
        let plaintext = case["plaintext"].as_str().unwrap().as_bytes();
        let sealed = SealedStateAct::from_plaintext(plaintext).unwrap();
        assert_eq!(*sealed.plaintext(), plaintext, "{name}");
        assert_eq!(
            hex::encode(sealed.act().signing_bytes()),
            case["signing_bytes"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            hex::encode(sealed.act().approval().canonical_bytes()),
            case["tap_canonical_bytes"].as_str().unwrap(),
            "{name}"
        );
        match sealed.signed().verify(&site()) {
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
    use crate::fixtures::security_key::{RP_ID, SoftSecurityKey};
    use crate::operator_signer::{EcdsaP256PublicKey, EcdsaP256Signature};
    use p256::ecdsa::signature::Signer as _;
    use passkeys::{ORIGIN, UP_UV, direct, web, web_with};
    let piv = p256::ecdsa::SigningKey::from_slice(&[0x51; 32]).unwrap();
    let erase = act(agent(), erase(), ERASE_WHY);
    let back = act(agent(), bring_back(), BACK_WHY);
    let by_piv: p256::ecdsa::Signature = piv.sign(&erase.signing_bytes());
    let by_piv = ActProof::Key {
        public_key: OperatorPublicKey::EcdsaP256(
            EcdsaP256PublicKey::from_p256(piv.verifying_key()),
        ),
        signature: OperatorSignature::EcdsaP256(EcdsaP256Signature::from_p256(
            &by_piv,
        ))
        .into(),
    };
    let es256 = SoftSecurityKey::es256(1);
    let eddsa = SoftSecurityKey::ed25519(1);
    let tap = |key, act: &StateAct| {
        let canonical = act.approval().canonical_bytes();
        web(key, &canonical, ORIGIN, UP_UV, RP_ID)
    };
    [
        ("erase, Ed25519 key", &erase, key_proof(&erase)),
        ("erase, P-256 key", &erase, by_piv),
        (
            "bring back, ES256 security key",
            &back,
            direct(&es256, &back, UP_UV, RP_ID),
        ),
        (
            "bring back, EdDSA security key",
            &back,
            direct(&eddsa, &back, UP_UV, RP_ID),
        ),
        (
            "erase, ES256 passkey in a browser",
            &erase,
            tap(&es256, &erase),
        ),
        (
            "bring back, EdDSA passkey in a browser",
            &back,
            tap(&eddsa, &back),
        ),
        // What a browser may add, which must go on verifying
        (
            "erase, synced passkey in a browser",
            &erase,
            web_with(&es256, &erase.approval().canonical_bytes(), &[]),
        ),
        (
            "erase, passkey with extension data in a browser",
            &erase,
            // {"a": true}
            web_with(
                &es256,
                &erase.approval().canonical_bytes(),
                &[0xa1, 0x61, 0x61, 0xf5],
            ),
        ),
    ]
    .into_iter()
    .map(|(name, act, proof)| {
        let why = match act.deed {
            Deed::Erase { .. } => ERASE_WHY,
            Deed::BringBack { .. } => BACK_WHY,
        };
        let sealed = seal(act.clone(), proof, why);
        sealed.signed().verify(&site()).unwrap();
        json!({
            "name": name,
            "signing_bytes": hex::encode(act.signing_bytes()),
            "tap_canonical_bytes":
                hex::encode(act.approval().canonical_bytes()),
            "plaintext":
                String::from_utf8(sealed.plaintext().to_vec()).unwrap(),
        })
    })
    .collect()
}
