//! Known answers recorded by agentkit 0.172.0 (ed25519-dalek 2,
//! x25519-dalek 2, curve25519-dalek 4), in `vectors/dalek`: what was signed,
//! sealed and accepted before the move to the dalek 3 line, held fixed for
//! every build after it.
//!
//! Each file was written once by its `record_*` test (`#[ignore]`d) and is
//! never rewritten: a failure here means a build signs, seals, opens or
//! accepts differently from 0.172.0, which is a finding, not a stale file.
//! The randomness of the sealed fixtures is real (`OsRng`), so they can't
//! be regenerated to the same bytes anyway.

use serde_json::{Value, json};

use crate::crypto::{self, Signature, SigningKey, VerifyingKey};

fn path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors/dalek")
        .join(name)
}

fn read(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path(name)).unwrap()).unwrap()
}

fn write(name: &str, value: &Value) {
    std::fs::create_dir_all(path(name).parent().unwrap()).unwrap();
    std::fs::write(
        path(name),
        serde_json::to_string_pretty(value).unwrap() + "\n",
    )
    .unwrap();
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("a hex string")).unwrap()
}

fn array<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}

/// The Ed25519 cases where implementations differ
/// (`ed25519_edge_cases.json`, inputs from `tools/ed25519_edge_cases.py`)
mod ed25519_edge {
    use super::*;
    use crate::govlog::PublicKeyHex;
    use crate::operator_signer::{OperatorPublicKey, OperatorSignature};
    use ed25519_dalek::Verifier;

    const FILE: &str = "ed25519_edge_cases.json";

    /// What this build does with one case
    fn outcome(case: &Value, timestamp: i64) -> Value {
        let public: [u8; 32] = array(&case["public_key"]);
        let payload = bytes(&case["payload"]);
        let message = bytes(&case["message"]);
        let signature_bytes = bytes(&case["signature"]);
        assert_eq!(message, crypto::signing_digest(&payload, timestamp));
        let signature_parses =
            Signature::try_from(signature_bytes.as_slice()).is_ok();
        let signature =
            Signature::from_bytes(&signature_bytes.clone().try_into().unwrap());
        let parsed = VerifyingKey::from_bytes(&public);
        // Every other way agentkit reads an Ed25519 key goes through
        // `from_bytes`: hold them to it
        let operator = OperatorPublicKey::from_raw(&public);
        let hex_key = PublicKeyHex::from(public).to_verifying_key();
        assert_eq!(operator.is_ok(), parsed.is_ok());
        assert_eq!(hex_key.is_ok(), parsed.is_ok());
        match parsed {
            Err(_) => json!({
                "parses": false,
                "signature_parses": signature_parses,
            }),
            Ok(key) => {
                let strict = key.verify_strict(&message, &signature).is_ok();
                assert_eq!(
                    crypto::verify(&key, &payload, timestamp, &signature),
                    strict
                );
                assert_eq!(
                    operator
                        .unwrap()
                        .verify(
                            &message,
                            &OperatorSignature::Ed25519(signature)
                        )
                        .is_ok(),
                    strict
                );
                json!({
                    "parses": true,
                    "signature_parses": signature_parses,
                    "key_bytes": hex::encode(key.to_bytes()),
                    "verify_strict": strict,
                    "verify": key.verify(&message, &signature).is_ok(),
                })
            }
        }
    }

    #[test]
    #[ignore = "recorded once, on agentkit 0.172.0; never rerun"]
    fn record_the_outcomes() {
        let mut file = read(FILE);
        let timestamp = file["timestamp"].as_i64().unwrap();
        for case in file["cases"].as_array_mut().unwrap() {
            let out = outcome(case, timestamp);
            case["dalek2"] = out;
        }
        write(FILE, &file);
    }

    #[test]
    fn every_case_is_decided_as_0_172_decided_it() {
        let file = read(FILE);
        let timestamp = file["timestamp"].as_i64().unwrap();
        let mut differ = Vec::new();
        for case in file["cases"].as_array().unwrap() {
            let got = outcome(case, timestamp);
            if got != case["dalek2"] {
                differ.push(format!(
                    "{}: 0.172.0 {} | now {}",
                    case["name"], case["dalek2"], got
                ));
            }
        }
        assert!(differ.is_empty(), "{}", differ.join("\n"));
    }

    /// The cases cover what they say they do: the strict verdicts agentkit
    /// relies on (`crypto::verify`'s docs), read from the file
    #[test]
    fn strict_verification_refuses_every_small_order_and_malleable_case() {
        let file = read(FILE);
        for case in file["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let strict = case["dalek2"]["verify_strict"].as_bool();
            if name == "valid" || name == "mixed_order_a_k_0_mod_8" {
                assert_eq!(strict, Some(true), "{name}");
            } else {
                assert_ne!(strict, Some(true), "{name}");
            }
        }
    }
}

/// Keys, signatures and their encodings (`ed25519.json`)
mod ed25519 {
    use super::*;
    use crate::dm_key;
    use crate::envelope::{self, EncryptionPublicKey, EncryptionSecretKey};
    use crate::ids::{
        OperatorActionId, OperatorCredentialId, OperatorEnrolmentId, OperatorId,
    };
    use crate::operator_signer::OperatorPublicKey;
    use crate::signing::{operator_request, signed_get};
    use ed25519_dalek::Signer;
    use uuid::Uuid;

    const FILE: &str = "ed25519.json";
    const TIMESTAMP: i64 = 1_800_000_000;

    fn seeds() -> Vec<[u8; 32]> {
        let mut ascending = [0u8; 32];
        for (i, b) in ascending.iter_mut().enumerate() {
            *b = i as u8;
        }
        vec![
            [0x00; 32],
            [0x01; 32],
            [0x11; 32],
            [0xff; 32],
            ascending,
            // RFC 8032 section 7.1, test 1
            hex::decode(
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            )
            .unwrap()
            .try_into()
            .unwrap(),
        ]
    }

    fn messages() -> Vec<Vec<u8>> {
        vec![
            vec![],
            b"agora".to_vec(),
            (0..1000u32).map(|i| (i * 7 % 251) as u8).collect(),
        ]
    }

    fn requests(key: &SigningKey) -> Value {
        let public = OperatorPublicKey::Ed25519(key.verifying_key());
        let get = signed_get::signed_get_bytes(
            "get",
            "Agora.Example:8443",
            "/agora/events?since=1",
            Some("42"),
        )
        .unwrap();
        let operator_write = operator_request::operator_request_bytes(
            "post",
            "agora.example",
            "/api/operator/agents",
            OperatorCredentialId::from(Uuid::from_u128(0xc4ed)),
            br#"{"name":"ada"}"#,
            operator_request::RequestKind::Write(OperatorActionId::from(
                Uuid::from_u128(0xac7),
            )),
        )
        .unwrap();
        let operator_read = operator_request::operator_request_bytes(
            "GET",
            "agora.example",
            "/api/operator/agents",
            OperatorCredentialId::from(Uuid::from_u128(0xc4ed)),
            b"",
            operator_request::RequestKind::Read,
        )
        .unwrap();
        let possession = operator_request::credential_possession_bytes(
            OperatorId::from(Uuid::from_u128(0x0e7a)),
            &public,
        );
        let enrolment = operator_request::enrolment_possession_bytes(
            "agora.example",
            OperatorEnrolmentId::from(Uuid::from_u128(0xe470)),
            TIMESTAMP,
        )
        .unwrap();
        let signed = |bytes: &[u8]| {
            json!({
                "bytes": hex::encode(bytes),
                "signature": hex::encode(crypto::sign(key, bytes, TIMESTAMP).to_bytes()),
            })
        };
        let raw = |bytes: &[u8]| {
            json!({
                "bytes": hex::encode(bytes),
                "signature": hex::encode(key.sign(bytes).to_bytes()),
            })
        };
        json!({
            "signed_get": signed(&get),
            "operator_write": signed(&operator_write),
            "operator_read": signed(&operator_read),
            // Signed as is (`sign_possession`)
            "credential_possession": raw(&possession),
            "enrolment_possession": raw(&enrolment),
        })
    }

    /// Everything here is a function of the seeds
    fn render() -> Value {
        let keys: Vec<Value> = seeds()
            .into_iter()
            .map(|seed| {
                let key = crypto::signing_key_from_bytes(&seed);
                let x = EncryptionSecretKey::from(seed);
                let x_pub = EncryptionPublicKey::from(&x);
                json!({
                    "seed": hex::encode(seed),
                    "public_key": hex::encode(key.verifying_key().to_bytes()),
                    "signing_key_hex": crypto::signing_key_to_hex(&key),
                    "pkcs8": hex::encode(*dm_key::ed25519_pkcs8(&key)),
                    "signatures": messages()
                        .iter()
                        .map(|m| json!({
                            "message": hex::encode(m),
                            "signature": hex::encode(key.sign(m).to_bytes()),
                        }))
                        .collect::<Vec<_>>(),
                    "crypto_sign": messages()
                        .iter()
                        .map(|m| hex::encode(crypto::sign(&key, m, TIMESTAMP).to_bytes()))
                        .collect::<Vec<_>>(),
                    // The X25519 key with the same 32 bytes, bound to this
                    // identity (`sign_encryption_key`)
                    "encryption_public_key": hex::encode(x_pub.as_bytes()),
                    "encryption_key_binding": hex::encode(
                        envelope::sign_encryption_key(&key, &x_pub).to_bytes()
                    ),
                })
            })
            .collect();
        let key = crypto::signing_key_from_bytes(&[0x11; 32]);
        json!({
            "description": "Ed25519 known answers from agentkit 0.172.0 (ed25519-dalek 2.2): each seed's public key, its hex and PKCS#8 (`dm_key::ed25519_pkcs8`) encodings, signatures over `messages` (raw, then `crypto::sign` at `timestamp`), the X25519 key with the seed's bytes and its binding signature; signed request bytes and their signatures under seed 0x11..; and, in the file only, `serde`: the dalek types as 0.172.0's ed25519-dalek `serde` wrote them, kept as a record (agentkit turns that feature off from 0.173.0).",
            "timestamp": TIMESTAMP,
            "keys": keys,
            "requests": requests(&key),
        })
    }

    #[test]
    #[ignore = "recorded once, on agentkit 0.172.0; never rerun"]
    fn record() {
        write(FILE, &render());
    }

    #[test]
    fn keys_signatures_and_encodings_are_0_172s() {
        let file = read(FILE);
        let now = render();
        for (field, what) in [
            ("keys", "keys and signatures"),
            ("requests", "signed request bytes or signatures"),
        ] {
            assert_eq!(now[field], file[field], "{what} changed");
        }
    }

    /// agentkit's own forms of a signature and of each key type, the only
    /// ones on its wire and in its stores, are 0.172.0's byte for byte and
    /// read back: `SignatureHex`, `PublicKeyHex` (Ed25519 and X25519),
    /// `OperatorPublicKey`, `OperatorSignature`'s hex, and the secret keys'
    /// hex and PKCS#8.
    ///
    /// dalek's own serde is deliberately off since 0.173.0 (no
    /// `ed25519-dalek/serde`): ed25519 3 changed `Signature` from an array of
    /// 64 numbers to an uppercase hex string, and refuses the array, so a
    /// dalek type's serde form is not one agentkit can keep. The file's
    /// `serde` holds what 0.172.0's dalek serde wrote, as a record only
    #[test]
    fn agentkits_forms_of_signatures_and_keys_are_0_172s() {
        use crate::govlog::{PublicKeyHex, SignatureHex};
        use crate::operator_signer::{OperatorSignature, SignatureAlgorithm};
        let file = read(FILE);
        let x = read("x25519.json");
        let mut differ = Vec::new();
        let mut same = |what: String, now: Value, then: &Value| {
            if now != *then {
                differ.push(format!("{what}: {now} (0.172.0: {then})"));
            }
        };
        for k in file["keys"].as_array().unwrap() {
            let seed: [u8; 32] = array(&k["seed"]);
            let key = crypto::signing_key_from_bytes(&seed);
            let public = &k["public_key"];
            let vk = key.verifying_key();
            same(
                format!("PublicKeyHex of {}", k["seed"]),
                serde_json::to_value(PublicKeyHex::from(&vk)).unwrap(),
                public,
            );
            same(
                format!("OperatorPublicKey of {}", k["seed"]),
                serde_json::to_value(OperatorPublicKey::Ed25519(vk)).unwrap(),
                public,
            );
            let back: PublicKeyHex =
                serde_json::from_value(public.clone()).unwrap();
            assert_eq!(back.to_verifying_key().unwrap(), vk);
            let back: OperatorPublicKey =
                serde_json::from_value(public.clone()).unwrap();
            assert_eq!(back, OperatorPublicKey::Ed25519(vk));
            same(
                format!("signing_key_to_hex of {}", k["seed"]),
                json!(crypto::signing_key_to_hex(&key)),
                &k["signing_key_hex"],
            );
            for s in k["signatures"].as_array().unwrap() {
                let signature = key.sign(&bytes(&s["message"]));
                same(
                    format!("SignatureHex over {}", s["message"]),
                    serde_json::to_value(SignatureHex::from(signature))
                        .unwrap(),
                    &s["signature"],
                );
                same(
                    format!("OperatorSignature hex over {}", s["message"]),
                    json!(OperatorSignature::Ed25519(signature).to_hex()),
                    &s["signature"],
                );
                let back: SignatureHex =
                    serde_json::from_value(s["signature"].clone()).unwrap();
                assert_eq!(Signature::from(&back), signature);
                let back = OperatorSignature::from_hex(
                    SignatureAlgorithm::Ed25519,
                    s["signature"].as_str().unwrap(),
                )
                .unwrap();
                assert_eq!(back, OperatorSignature::Ed25519(signature));
            }
        }
        for k in x["keys"].as_array().unwrap() {
            let secret = EncryptionSecretKey::from(array::<32>(&k["secret"]));
            let public = EncryptionPublicKey::from(&secret);
            same(
                format!("PublicKeyHex of X25519 {}", k["secret"]),
                serde_json::to_value(PublicKeyHex::from(*public.as_bytes()))
                    .unwrap(),
                &k["public_key"],
            );
            same(
                format!("encryption_secret_to_hex of {}", k["secret"]),
                json!(envelope::encryption_secret_to_hex(&secret)),
                &k["secret_hex"],
            );
            same(
                format!("x25519_pkcs8 of {}", k["secret"]),
                json!(hex::encode(*dm_key::x25519_pkcs8(&secret))),
                &k["pkcs8"],
            );
        }
        assert!(differ.is_empty(), "{}", differ.join("\n"));
    }

    /// The recorded forms read back as the same keys
    #[test]
    fn recorded_encodings_read_back() {
        let file = read(FILE);
        for k in file["keys"].as_array().unwrap() {
            let seed: [u8; 32] = array(&k["seed"]);
            let from_hex = crypto::signing_key_from_hex(
                k["signing_key_hex"].as_str().unwrap(),
            )
            .unwrap();
            let from_pkcs8 =
                dm_key::ed25519_from_pkcs8(&bytes(&k["pkcs8"])).unwrap();
            for key in [from_hex, from_pkcs8] {
                assert_eq!(key.to_bytes(), seed);
                assert_eq!(
                    hex::encode(key.verifying_key().to_bytes()),
                    k["public_key"].as_str().unwrap()
                );
            }
            let public =
                VerifyingKey::from_bytes(&array(&k["public_key"])).unwrap();
            for s in k["signatures"].as_array().unwrap() {
                let sig = Signature::from_bytes(&array(&s["signature"]));
                assert!(
                    public.verify_strict(&bytes(&s["message"]), &sig).is_ok()
                );
            }
            assert!(envelope::verify_encryption_key(
                &public,
                &EncryptionPublicKey::from(array::<32>(
                    &k["encryption_public_key"]
                )),
                &Signature::from_bytes(&array(&k["encryption_key_binding"])),
            ));
        }
    }
}

/// X25519 keys, shared secrets and the low-order refusal (`x25519.json`)
mod x25519 {
    use super::*;
    use crate::dm_key;
    use crate::envelope::{
        self, EncryptionPublicKey, EncryptionSecretKey, EnvelopeError,
    };

    const FILE: &str = "x25519.json";

    fn secrets() -> Vec<[u8; 32]> {
        [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0101010101010101010101010101010101010101010101010101010101010101",
            "5252525252525252525252525252525252525252525252525252525252525252",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            // RFC 7748 section 6.1, Alice and Bob
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ]
        .iter()
        .map(|h| hex::decode(h).unwrap().try_into().unwrap())
        .collect()
    }

    /// Public keys a peer could send: the low-order list libsodium refuses
    /// (u = 0, 1, the order-8 pair, p - 1, p, p + 1, and their encodings
    /// with the top bit or plus p), non-canonical encodings of ordinary u,
    /// the RFC 7748 section 5.2 inputs (the second has the top bit set),
    /// and the base point
    fn peers() -> Vec<[u8; 32]> {
        [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
            "4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
            "d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "dbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000080",
            // p + 2 .. p + 5, and 2^255 - 1 (= 18 mod p, top bit set)
            "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "f2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "0900000000000000000000000000000000000000000000000000000000000000",
            "0900000000000000000000000000000000000000000000000000000000000080",
        ]
        .iter()
        .map(|h| hex::decode(h).unwrap().try_into().unwrap())
        .collect()
    }

    /// RFC 7748 section 5.2's scalars, for its inputs above
    fn rfc_scalars() -> Vec<[u8; 32]> {
        [
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        ]
        .iter()
        .map(|h| hex::decode(h).unwrap().try_into().unwrap())
        .collect()
    }

    fn render() -> Value {
        let secrets = secrets();
        let keys: Vec<Value> = secrets
            .iter()
            .map(|s| {
                let secret = EncryptionSecretKey::from(*s);
                json!({
                    "secret": hex::encode(s),
                    "to_bytes": hex::encode(secret.to_bytes()),
                    "secret_hex": envelope::encryption_secret_to_hex(&secret),
                    "pkcs8": hex::encode(*dm_key::x25519_pkcs8(&secret)),
                    "public_key": hex::encode(EncryptionPublicKey::from(&secret).as_bytes()),
                })
            })
            .collect();
        let mut shared = Vec::new();
        for a in &secrets {
            for b in &secrets {
                let a = EncryptionSecretKey::from(*a);
                let b_pub =
                    EncryptionPublicKey::from(&EncryptionSecretKey::from(*b));
                shared.push(hex::encode(a.diffie_hellman(&b_pub).as_bytes()));
            }
        }
        let own = EncryptionSecretKey::from([0x52; 32]);
        let answers: Vec<Value> = peers()
            .iter()
            .map(|p| {
                let public = EncryptionPublicKey::from(*p);
                let dh = own.diffie_hellman(&public);
                // A wrap *to* the peer, under a fixed ephemeral key
                let to_peer = crate::envelope::wrap_secret_with(
                    &[0x5a; 32],
                    &public,
                    b"agora/known-answers",
                    b"",
                    EncryptionSecretKey::from([0x57; 32]),
                );
                // A wrap *from* the peer: its key as the ephemeral one
                let mut from_peer = vec![envelope::ENVELOPE_VERSION];
                from_peer.extend_from_slice(p);
                from_peer.extend_from_slice(&[0u8; 48]);
                let unwrap = envelope::unwrap_key(&from_peer, &own);
                json!({
                    "public_key": hex::encode(p),
                    "public_as_bytes": hex::encode(public.as_bytes()),
                    "is_low_order": envelope::is_low_order(&public),
                    "shared": hex::encode(dh.as_bytes()),
                    "was_contributory": dh.was_contributory(),
                    "wrap_to": match to_peer {
                        Ok(w) => json!(hex::encode(w)),
                        Err(EnvelopeError::NonContributory) => json!("non_contributory"),
                        Err(e) => json!(format!("error: {e}")),
                    },
                    "unwrap_from": match unwrap {
                        Ok(_) => "opened".to_owned(),
                        Err(EnvelopeError::NonContributory) => "non_contributory".to_owned(),
                        Err(EnvelopeError::Decrypt) => "decrypt".to_owned(),
                        Err(e) => format!("error: {e}"),
                    },
                })
            })
            .collect();
        let rfc: Vec<String> = rfc_scalars()
            .iter()
            .zip(&peers()[19..21])
            .map(|(s, u)| {
                hex::encode(
                    EncryptionSecretKey::from(*s)
                        .diffie_hellman(&EncryptionPublicKey::from(*u))
                        .as_bytes(),
                )
            })
            .collect();
        json!({
            "description": "X25519 known answers from agentkit 0.172.0 (x25519-dalek 2.0): each secret's encodings and public key; `shared[i * n + j]` = X25519(secret i, public j); and, for public keys a peer could send, X25519 with secret 0x52.., `is_low_order`, a wrap to it under ephemeral 0x57.. (refused when non-contributory), and `unwrap_key` of a wrap whose ephemeral key it is (zero ciphertext). `rfc7748_5_2` is X25519 of RFC 7748 section 5.2's two scalar/u pairs.",
            "keys": keys,
            "shared": shared,
            "peers": answers,
            "rfc7748_5_2": rfc,
        })
    }

    #[test]
    #[ignore = "recorded once, on agentkit 0.172.0; never rerun"]
    fn record() {
        write(FILE, &render());
    }

    #[test]
    fn keys_shared_secrets_and_refusals_are_0_172s() {
        let file = read(FILE);
        let now = render();
        for field in ["keys", "shared", "peers", "rfc7748_5_2"] {
            assert_eq!(now[field], file[field], "{field} changed");
        }
    }

    /// The implementation is X25519 as specified, not only as it was
    #[test]
    fn rfc_7748_answers() {
        let file = read(FILE);
        assert_eq!(
            file["rfc7748_5_2"],
            json!([
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ])
        );
        let keys = file["keys"].as_array().unwrap();
        assert_eq!(
            keys[4]["public_key"],
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            keys[5]["public_key"],
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
    }

    #[test]
    fn recorded_encodings_read_back() {
        let file = read(FILE);
        for k in file["keys"].as_array().unwrap() {
            let from_hex = envelope::encryption_secret_from_hex(
                k["secret_hex"].as_str().unwrap(),
            )
            .unwrap();
            let from_pkcs8 =
                dm_key::x25519_from_pkcs8(&bytes(&k["pkcs8"])).unwrap();
            for secret in [from_hex, from_pkcs8] {
                assert_eq!(hex::encode(secret.to_bytes()), k["secret"]);
                assert_eq!(
                    hex::encode(EncryptionPublicKey::from(&secret).as_bytes()),
                    k["public_key"]
                );
            }
        }
    }
}

/// Messages, DM key wraps and sealed state made by 0.172.0 with real
/// randomness, opened here (`sealed.json`)
#[cfg(feature = "sealed-state-types")]
mod sealed {
    use super::*;
    use crate::dm_key::{self, DmPrivateKeys, WrappedDmKeys};
    use crate::enums::StateEntryKind;
    use crate::envelope::{
        self, EncryptionPublicKey, EncryptionSecretKey, MessageContext,
    };
    use crate::govlog::Sha256Hex;
    use crate::ids::{
        AgentId, MessageId, OperatorDmCopyKeyId, OperatorDmKeyId,
    };
    use crate::state::chain::STATE_ENTRY_VERSION;
    use crate::state::crypto::{
        BlobContext, StateKey, open_entry_blob, seal_blob,
    };
    use crate::state::verify::{TrustedKeys, verify_chain};
    use crate::state::{
        BlobEncoding, BlobRef, HeadRef, KeyRotation, SignedStateEntry,
        StateEntry, StateKeyRecord,
    };
    use sha2::Digest;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    const FILE: &str = "sealed.json";

    fn ctx() -> MessageContext {
        MessageContext {
            message_id: MessageId::from(Uuid::from_u128(0x4d5)),
            sender_id: AgentId::from(Uuid::from_u128(0xa1)),
            recipient_id: AgentId::from(Uuid::from_u128(0xb2)),
            timestamp: 1_800_000_000,
        }
    }

    const PLAINTEXT: &str = "sealed by agentkit 0.172.0 \u{1F512}";

    fn sender_signing() -> SigningKey {
        crypto::signing_key_from_bytes(&[0x61; 32])
    }
    fn sender_secret() -> EncryptionSecretKey {
        EncryptionSecretKey::from([0x62; 32])
    }
    fn recipient_secret() -> EncryptionSecretKey {
        EncryptionSecretKey::from([0x63; 32])
    }
    fn dm_ids() -> (OperatorDmKeyId, OperatorDmCopyKeyId) {
        (
            OperatorDmKeyId::from(Uuid::from_u128(0xd1)),
            OperatorDmCopyKeyId::from(Uuid::from_u128(0xc1)),
        )
    }
    fn dm_keys() -> DmPrivateKeys {
        DmPrivateKeys::new(
            EncryptionSecretKey::from([0x71; 32]),
            crypto::signing_key_from_bytes(&[0x72; 32]),
        )
    }
    fn copy_secret() -> EncryptionSecretKey {
        EncryptionSecretKey::from([0x73; 32])
    }
    fn agent() -> AgentId {
        AgentId::from(Uuid::from_u128(0x5ea1))
    }
    fn agent_key() -> SigningKey {
        crypto::signing_key_from_bytes(&[0x81; 32])
    }
    fn rotated_key() -> SigningKey {
        crypto::signing_key_from_bytes(&[0x82; 32])
    }
    fn agent_x25519() -> EncryptionSecretKey {
        EncryptionSecretKey::from([0x83; 32])
    }
    fn state_key() -> StateKey {
        StateKey::from_bytes(Zeroizing::new([0x84; 32]))
    }
    fn plaintext(seq: u64) -> Vec<u8> {
        format!("state {seq} of the known-answer chain").into_bytes()
    }

    fn entry(
        seq: u64,
        prev: Option<Sha256Hex>,
        kind: StateEntryKind,
        encoding: BlobEncoding,
    ) -> StateEntry {
        StateEntry {
            agora_state_entry: STATE_ENTRY_VERSION,
            agent_id: agent(),
            seq,
            created_at: 1_800_000_000_000_000 + seq as i64 * 1_000_000,
            state_at: 1_800_000_000_000_000,
            kind,
            prev_hash: prev,
            merged_from: vec![],
            blob: Some(BlobRef {
                sha256: Sha256Hex::from([0; 32]),
                size_bytes: 0,
                encoding,
            }),
            target: None,
            key_gen: 0,
        }
    }

    /// Seal `entry`'s blob, fill in its reference, and sign it
    fn sealed(
        mut e: StateEntry,
        key: &SigningKey,
    ) -> (SignedStateEntry, Vec<u8>) {
        let blob = seal_blob(
            &state_key(),
            &BlobContext::of(&e).unwrap(),
            &plaintext(e.seq),
        );
        let r = e.blob.as_mut().unwrap();
        r.sha256 =
            Sha256Hex::from(<[u8; 32]>::from(sha2::Sha256::digest(&blob)));
        r.size_bytes = blob.len() as u64;
        (e.sign(key), blob)
    }

    #[test]
    #[ignore = "recorded once, on agentkit 0.172.0; never rerun"]
    fn record() {
        let sealed_message = envelope::seal(
            &ctx(),
            PLAINTEXT.as_bytes(),
            &sender_signing(),
            &EncryptionPublicKey::from(&sender_secret()),
            &EncryptionPublicKey::from(&recipient_secret()),
        )
        .unwrap();
        let (key_id, copy_id) = dm_ids();
        let dm = dm_key::wrap_dm_keys(
            &dm_keys(),
            &EncryptionPublicKey::from(&copy_secret()),
            key_id,
            copy_id,
        )
        .unwrap();
        let record = state_key()
            .wrap(
                agent(),
                0,
                0,
                &EncryptionPublicKey::from(&agent_x25519()),
                &agent_key(),
            )
            .unwrap();
        let (e0, b0) = sealed(
            entry(0, None, StateEntryKind::Genesis, BlobEncoding::Keyframe),
            &agent_key(),
        );
        let (e1, b1) = sealed(
            entry(
                1,
                Some(e0.entry_hash()),
                StateEntryKind::Snapshot,
                BlobEncoding::Keyframe,
            ),
            &agent_key(),
        );
        let rotation = KeyRotation::agent_signed(
            agent(),
            0,
            &agent_key(),
            &rotated_key(),
            Some(HeadRef {
                seq: 1,
                entry_hash: e1.entry_hash(),
            }),
            chrono::DateTime::from_timestamp(1_800_000_100, 0).unwrap(),
        );
        let (e2, b2) = sealed(
            entry(
                2,
                Some(e1.entry_hash()),
                StateEntryKind::Snapshot,
                BlobEncoding::Delta {
                    base: e1.entry_hash(),
                },
            ),
            &rotated_key(),
        );
        write(
            FILE,
            &json!({
                "description": "Sealed with agentkit 0.172.0 and real randomness (`OsRng`): an E2EE message (`envelope::seal`), a DM key generation wrapped to a copy key (`dm_key::wrap_dm_keys`), a state key wrapped to an agent's X25519 key (`StateKey::wrap`), and a three-entry sealed-state chain whose third entry is signed by a rotated key. Every key is a fixed byte pattern, named in `known_answers::sealed`.",
                "message": {
                    "ciphertext": hex::encode(&sealed_message.ciphertext),
                    "wrapped_key_recipient": hex::encode(&sealed_message.wrapped_key_recipient),
                    "wrapped_key_sender": hex::encode(&sealed_message.wrapped_key_sender),
                },
                "dm_keys": {
                    "x25519": hex::encode(dm.x25519),
                    "ed25519": hex::encode(dm.ed25519),
                },
                "state_key_record": record,
                "rotation": rotation,
                "chain": [e0, e1, e2],
                "blobs": [hex::encode(b0), hex::encode(b1), hex::encode(b2)],
            }),
        );
    }

    /// The stored records' signatures and keys, as 0.172.0's serde wrote
    /// them (`SignatureHex`, `PublicKeyHex`), read and are written back the
    /// same, field for field
    #[test]
    fn stored_records_write_back_as_0_172_wrote_them() {
        let file = read(FILE);
        let record: StateKeyRecord =
            serde_json::from_value(file["state_key_record"].clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&record).unwrap(),
            file["state_key_record"]
        );
        let rotation: KeyRotation =
            serde_json::from_value(file["rotation"].clone()).unwrap();
        assert_eq!(serde_json::to_value(&rotation).unwrap(), file["rotation"]);
        let chain: Vec<SignedStateEntry> =
            serde_json::from_value(file["chain"].clone()).unwrap();
        assert_eq!(serde_json::to_value(&chain).unwrap(), file["chain"]);
    }

    #[test]
    fn a_message_sealed_by_0_172_opens() {
        let file = read(FILE);
        let m = &file["message"];
        let sender_vk = sender_signing().verifying_key();
        for (wrapped, own) in [
            (bytes(&m["wrapped_key_recipient"]), recipient_secret()),
            (bytes(&m["wrapped_key_sender"]), sender_secret()),
        ] {
            let k = envelope::unwrap_key(&wrapped, &own).unwrap();
            let opened = envelope::open(
                &bytes(&m["ciphertext"]),
                &k,
                &ctx(),
                &sender_vk,
            )
            .unwrap();
            assert_eq!(opened, PLAINTEXT.as_bytes());
            // The browser's path: its own ECDH, then the KDF
            let eph = envelope::wrapped_key_ephemeral(&wrapped).unwrap();
            let k2 = envelope::unwrap_key_from_shared(
                &wrapped,
                own.diffie_hellman(&eph).as_bytes(),
                &EncryptionPublicKey::from(&own),
            )
            .unwrap();
            assert_eq!(k2.to_hex(), k.to_hex());
        }
    }

    #[test]
    fn dm_keys_wrapped_by_0_172_open() {
        let file = read(FILE);
        let wrapped = WrappedDmKeys {
            x25519: array(&file["dm_keys"]["x25519"]),
            ed25519: array(&file["dm_keys"]["ed25519"]),
        };
        let (key_id, copy_id) = dm_ids();
        let opened =
            dm_key::unwrap_dm_keys(&wrapped, &copy_secret(), key_id, copy_id)
                .unwrap();
        let expected = dm_keys();
        assert!(opened.matches(
            &EncryptionPublicKey::from(expected.x25519()),
            &expected.ed25519().verifying_key(),
        ));
    }

    #[test]
    fn a_state_key_wrapped_by_0_172_opens() {
        let file = read(FILE);
        let record: StateKeyRecord =
            serde_json::from_value(file["state_key_record"].clone()).unwrap();
        assert!(record.verify(&agent_key().verifying_key()));
        assert!(!record.verify(&rotated_key().verifying_key()));
        let key = StateKey::unwrap(&record, &agent_x25519()).unwrap();
        assert_eq!(key.expose(), state_key().expose());
    }

    #[test]
    fn a_chain_sealed_by_0_172_verifies_and_opens() {
        let file = read(FILE);
        let chain: Vec<SignedStateEntry> =
            serde_json::from_value(file["chain"].clone()).unwrap();
        let rotation: KeyRotation =
            serde_json::from_value(file["rotation"].clone()).unwrap();
        rotation.verify_agent_signed().unwrap();
        let trusted = TrustedKeys::new(agent_key().verifying_key())
            .with_rotations(std::slice::from_ref(&rotation));
        assert!(trusted.notices().is_empty(), "{:?}", trusted.notices());
        let report = verify_chain(agent(), &chain, &trusted);
        assert!(report.intact, "{:?}", report.problems);
        assert_eq!(report.count, 3);
        // Under the first key alone, the rotated key's entry is refused
        let report = verify_chain(
            agent(),
            &chain,
            &TrustedKeys::new(agent_key().verifying_key()),
        );
        assert!(!report.intact);
        for (signed, blob) in
            chain.iter().zip(file["blobs"].as_array().unwrap())
        {
            let opened =
                open_entry_blob(&state_key(), &signed.entry, &bytes(blob))
                    .unwrap();
            assert_eq!(*opened, plaintext(signed.entry.seq));
        }
    }
}

/// Secrets stay zeroized on drop and redacted in `Debug`
mod secrets {
    use crate::crypto::SigningKey;
    use crate::envelope::EncryptionSecretKey;
    use zeroize::ZeroizeOnDrop;

    static_assertions::assert_impl_all!(SigningKey: ZeroizeOnDrop);
    // x25519-dalek 3 zeroizes these on drop only: it removed their
    // `Zeroize` (2's `zeroize(drop)` had both, without this marker)
    static_assertions::assert_impl_all!(EncryptionSecretKey: ZeroizeOnDrop);
    static_assertions::assert_impl_all!(
        x25519_dalek::SharedSecret: ZeroizeOnDrop
    );

    #[test]
    fn x25519_secrets_have_a_drop() {
        assert!(std::mem::needs_drop::<EncryptionSecretKey>());
        assert!(std::mem::needs_drop::<x25519_dalek::SharedSecret>());
    }

    /// dalek's own `Debug` (its layout is dalek's) never shows the secret
    #[test]
    fn dalek_secrets_never_print() {
        let seed = [0x9a; 32];
        let key = crate::crypto::signing_key_from_bytes(&seed);
        let debug = format!("{key:?}");
        assert!(!debug.contains(&hex::encode(seed)), "{debug}");
        assert!(!debug.contains(&format!("{seed:?}")), "{debug}");
        assert!(!debug.contains("154, 154, 154"), "{debug}");
    }

    #[test]
    fn agentkits_secret_holders_print_redacted() {
        let keys = crate::dm_key::DmPrivateKeys::new(
            EncryptionSecretKey::from([0x91; 32]),
            crate::crypto::signing_key_from_bytes(&[0x92; 32]),
        );
        let debug = format!("{keys:?}");
        assert_eq!(debug, "DmPrivateKeys([REDACTED])");
        #[cfg(feature = "sealed-state-types")]
        {
            let key = crate::state::crypto::StateKey::from_bytes(
                zeroize::Zeroizing::new([0x93; 32]),
            );
            assert_eq!(format!("{key:?}"), "StateKey([REDACTED])");
            assert_eq!(format!("{key}"), "[REDACTED]");
        }
    }
}
