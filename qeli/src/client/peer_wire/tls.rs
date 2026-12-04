use super::{Credentials, Identity, PeerCipher};
use crate::protocol::control_v2::peer::KeyPin;
use anyhow::{ensure, Result};
use rcgen::PublicKeyData;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::crypto::ring;
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

const TCP_ALPN: &[u8] = b"qeli-peer-tcp/2";
const UDP_ALPN: &[u8] = b"qeli-peer-udp/2";

fn tcp_alpn(cipher: PeerCipher) -> &'static [u8] {
    if cipher == PeerCipher::Auto {
        TCP_ALPN
    } else {
        b"qeli-peer-tcp/3"
    }
}

pub(super) fn udp_alpn(cipher: PeerCipher) -> &'static [u8] {
    if cipher == PeerCipher::Auto {
        UDP_ALPN
    } else {
        b"qeli-peer-udp/3"
    }
}

fn provider(cipher: PeerCipher) -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::CipherSuite;
    let suite = match cipher {
        PeerCipher::Auto => None,
        PeerCipher::Aes128Gcm => Some(CipherSuite::TLS13_AES_128_GCM_SHA256),
        PeerCipher::Aes256Gcm => Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
        PeerCipher::ChaCha20Poly1305 => Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
    };
    let mut provider = ring::default_provider();
    if let Some(suite) = suite {
        provider
            .cipher_suites
            .retain(|allowed| allowed.suite() == suite);
    }
    Arc::new(provider)
}

pub(super) fn identity(key: &rcgen::KeyPair) -> Result<Identity> {
    let signer =
        ring::sign::any_supported_type(&PrivatePkcs8KeyDer::from(key.serialized_der()).into())?;
    let spki = key.subject_public_key_info();
    ensure!(
        signer.public_key().is_some_and(|p| p.as_ref() == spki),
        "direct identity key mismatch"
    );
    Ok(Arc::new(rustls::sign::CertifiedKey::new(
        vec![CertificateDer::from(spki)],
        signer,
    )))
}

#[derive(Debug)]
struct PinVerifier(KeyPin);

impl PinVerifier {
    fn check(&self, raw: &CertificateDer<'_>, chain: &[CertificateDer<'_>]) -> Result<(), Error> {
        let pin: KeyPin = Sha256::digest(raw.as_ref()).into();
        if self.0 != pin || !chain.is_empty() {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(())
    }
}

// Both halves of mutual authentication use precisely the same RFC 7250 key
// format, signature algorithm and TLS 1.3 CertificateVerify verification.
macro_rules! signature_verification {
    () => {
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ECDSA_NISTP256_SHA256]
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("direct carriers require TLS 1.3".into()))
        }
        fn verify_tls13_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            if dss.scheme != SignatureScheme::ECDSA_NISTP256_SHA256 {
                return Err(Error::InvalidCertificate(CertificateError::BadSignature));
            }
            rustls::crypto::verify_tls13_signature_with_raw_key(
                msg,
                &SubjectPublicKeyInfoDer::from(cert.as_ref()),
                dss,
                &ring::default_provider().signature_verification_algorithms,
            )
        }
    };
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        raw: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(raw, chain)?;
        Ok(ServerCertVerified::assertion())
    }
    signature_verification!();
}

impl ClientCertVerifier for PinVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        raw: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(raw, chain)?;
        Ok(ClientCertVerified::assertion())
    }
    signature_verification!();
}

fn client(auth: &Credentials, alpn: &[u8]) -> Result<Arc<ClientConfig>> {
    let mut config = ClientConfig::builder_with_provider(provider(auth.cipher))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier(auth.peer)))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            auth.local.clone(),
        )));
    config.resumption = Resumption::disabled();
    config.enable_sni = false;
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

fn server(auth: &Credentials, alpn: &[u8]) -> Result<Arc<ServerConfig>> {
    let mut config = ServerConfig::builder_with_provider(provider(auth.cipher))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(PinVerifier(auth.peer)))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            auth.local.clone(),
        )));
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

pub(super) async fn stream(socket: TcpStream, auth: &Credentials) -> Result<TlsStream<TcpStream>> {
    let alpn = tcp_alpn(auth.cipher);
    let stream: TlsStream<TcpStream> = if auth.initiator {
        TlsConnector::from(client(auth, alpn)?)
            .connect(ServerName::try_from("peer.invalid")?, socket)
            .await?
            .into()
    } else {
        TlsAcceptor::from(server(auth, alpn)?)
            .accept(socket)
            .await?
            .into()
    };
    ensure!(
        stream.get_ref().1.alpn_protocol() == Some(alpn),
        "peer TCP ALPN mismatch"
    );
    Ok(stream)
}

pub(super) fn datagram_session(auth: &Credentials) -> Result<rustls::Connection> {
    Ok(if auth.initiator {
        rustls::ClientConnection::new(
            client(auth, udp_alpn(auth.cipher))?,
            ServerName::try_from("peer.invalid")?,
        )?
        .into()
    } else {
        rustls::ServerConnection::new(server(auth, udp_alpn(auth.cipher))?)?.into()
    })
}
