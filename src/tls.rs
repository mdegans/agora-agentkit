//! The TLS key exchange of a program's own connections.
//!
//! [`install`] puts X25519MLKEM768 first: a recording of the connection can
//! then be opened only by breaking both X25519 and ML-KEM-768. Certificates,
//! signatures and encryption stay `ring`'s, and so do the key exchanges a
//! server without the hybrid one chooses from. Some versions of rustls offer
//! the hybrid's X25519 half on its own too, and then Graviola does that one.

use rustls::{NamedGroup, crypto::CryptoProvider};

/// What [`install`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "without the hybrid key exchange, say so in the program's log"]
pub enum Installed {
    /// X25519MLKEM768 is offered first.
    Hybrid,
    /// This processor lacks an instruction set that the hybrid key exchange
    /// needs. Connections work as they did without it.
    ClassicalOnly,
    /// The process had a provider already, and it stays.
    AlreadySet,
}

/// Make [`provider`] the process's default, for every `reqwest` client and
/// `lettre` transport built afterwards: call it first in `main`. `sqlx` names
/// `ring` itself and isn't changed.
pub fn install() -> Installed {
    let provider = provider();
    let done = if offers_hybrid(&provider) {
        Installed::Hybrid
    } else {
        Installed::ClassicalOnly
    };
    match provider.install_default() {
        Ok(()) => done,
        Err(_) => Installed::AlreadySet,
    }
}

/// `ring`'s provider, with X25519MLKEM768 first where the processor can.
pub fn provider() -> CryptoProvider {
    with_hybrid(supported())
}

/// Whether `provider` offers X25519MLKEM768.
pub fn offers_hybrid(provider: &CryptoProvider) -> bool {
    provider
        .kx_groups
        .iter()
        .any(|group| group.name() == NamedGroup::X25519MLKEM768)
}

fn with_hybrid(supported: bool) -> CryptoProvider {
    // Deprecated by rustls for having no post-quantum key exchange, which is
    // what this module adds
    #[allow(deprecated)]
    let ring = rustls::crypto::ring::default_provider();
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if supported {
        let kx_groups = rustls_graviola::default_provider()
            .kx_groups
            .into_iter()
            .filter(|group| group.name() == NamedGroup::X25519MLKEM768)
            .chain(ring.kx_groups.iter().copied())
            .collect();
        return CryptoProvider { kx_groups, ..ring };
    }
    let _ = supported;
    ring
}

/// Graviola panics at its first use on a processor it doesn't support. Its own
/// check leaves out what some of its code uses, so that is asked for here.
#[cfg(target_arch = "x86_64")]
fn supported() -> bool {
    use std::arch::is_x86_feature_detected as has;
    graviola::util::is_cpu_supported()
        && has!("aes")
        && has!("pclmulqdq")
        && has!("ssse3")
        && has!("avx")
        && has!("avx2")
        && has!("adx")
        && has!("bmi1")
        && has!("bmi2")
        && has!("popcnt")
}

#[cfg(target_arch = "aarch64")]
fn supported() -> bool {
    graviola::util::is_cpu_supported()
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn supported() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ed25519_dalek::SigningKey;
    use rustls::{
        ClientConfig, ClientConnection, DigitallySignedStruct,
        DistinguishedName, ServerConfig, ServerConnection, SignatureScheme,
        client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        },
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
        server::AlwaysResolvesServerRawPublicKeys,
        sign::CertifiedKey,
    };

    use super::*;

    /// Takes any key: these tests are about the key exchange.
    #[derive(Debug)]
    struct AnyKey;

    impl ServerCertVerifier for AnyKey {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }

        fn requires_raw_public_keys(&self) -> bool {
            true
        }

        fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
            None
        }
    }

    /// A handshake in memory, and the key exchange both sides agreed on.
    fn handshake(client: CryptoProvider, server: CryptoProvider) -> NamedGroup {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut pkcs8 =
            hex::decode("302e020100300506032b657004220420").unwrap();
        pkcs8.extend(key.to_bytes());
        let mut spki = hex::decode("302a300506032b6570032100").unwrap();
        spki.extend(key.verifying_key().to_bytes());
        let signer = server
            .key_provider
            .load_private_key(PrivatePkcs8KeyDer::from(pkcs8).into())
            .unwrap();
        let certified = CertifiedKey::new(vec![spki.into()], signer);

        let server = ServerConfig::builder_with_provider(Arc::new(server))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(
                AlwaysResolvesServerRawPublicKeys::new(Arc::new(certified)),
            ));
        let client = ClientConfig::builder_with_provider(Arc::new(client))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyKey))
            .with_no_client_auth();
        let mut server = ServerConnection::new(Arc::new(server)).unwrap();
        let mut client = ClientConnection::new(
            Arc::new(client),
            "agora.test".try_into().unwrap(),
        )
        .unwrap();

        while client.is_handshaking() || server.is_handshaking() {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            if !wire.is_empty() {
                server.read_tls(&mut wire.as_slice()).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            if !wire.is_empty() {
                client.read_tls(&mut wire.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        let agreed = client.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(
            server.negotiated_key_exchange_group().unwrap().name(),
            agreed
        );
        agreed
    }

    /// `ring`'s first choice, which a version of rustls may change.
    fn classical_first() -> NamedGroup {
        let first = with_hybrid(false).kx_groups[0].name();
        assert_ne!(first, NamedGroup::X25519MLKEM768);
        first
    }

    #[test]
    fn two_of_ours_agree_on_the_hybrid_key_exchange() {
        assert!(supported(), "a processor too old to test this on");
        assert_eq!(
            handshake(provider(), provider()),
            NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn a_server_without_it_still_gets_a_connection() {
        assert_eq!(
            handshake(provider(), with_hybrid(false)),
            classical_first()
        );
    }

    #[test]
    fn a_server_that_asks_for_another_curve_gets_it() {
        let mut server = with_hybrid(false);
        server
            .kx_groups
            .retain(|group| group.name() == NamedGroup::secp256r1);
        assert_eq!(handshake(provider(), server), NamedGroup::secp256r1);
    }

    #[test]
    fn a_server_with_only_the_hybrid_one_gets_it() {
        let mut server = provider();
        server.kx_groups.truncate(1);
        assert_eq!(handshake(provider(), server), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn without_the_instructions_only_rings_own_are_offered() {
        let provider = with_hybrid(false);
        assert!(!offers_hybrid(&provider));
        assert_eq!(handshake(provider, with_hybrid(true)), classical_first());
    }

    /// Only the key exchange is Graviola's.
    #[test]
    fn everything_else_is_rings() {
        let (ours, ring) = (provider(), with_hybrid(false));
        assert_eq!(ours.kx_groups.len(), ring.kx_groups.len() + 1);
        assert_eq!(ours.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert_eq!(
            format!("{:?}", ours.cipher_suites),
            format!("{:?}", ring.cipher_suites)
        );
        assert_eq!(
            format!("{:?}", ours.secure_random),
            format!("{:?}", ring.secure_random)
        );
        assert_eq!(
            format!("{:?}", ours.key_provider),
            format!("{:?}", ring.key_provider)
        );
    }

    /// The only test in this crate that may set the process's default.
    #[test]
    fn install_sets_the_default_once_and_says_what_it_did() {
        assert_eq!(install(), Installed::Hybrid);
        assert!(offers_hybrid(CryptoProvider::get_default().unwrap()));
        assert_eq!(install(), Installed::AlreadySet);
    }
}
