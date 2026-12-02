use super::{Credentials, Identity};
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

const TCP_ALPN: &[u8] = b"qeli-peer-tcp/1";
pub(super) const UDP_ALPN: &[u8] = b"qeli-peer-udp/1";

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
    let mut config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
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
    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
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
    let stream: TlsStream<TcpStream> = if auth.initiator {
        TlsConnector::from(client(auth, TCP_ALPN)?)
            .connect(ServerName::try_from("peer.invalid")?, socket)
            .await?
            .into()
    } else {
        TlsAcceptor::from(server(auth, TCP_ALPN)?)
            .accept(socket)
            .await?
            .into()
    };
    ensure!(
        stream.get_ref().1.alpn_protocol() == Some(TCP_ALPN),
        "peer TCP ALPN mismatch"
    );
    Ok(stream)
}

pub(super) fn datagram_session(auth: &Credentials) -> Result<rustls::Connection> {
    Ok(if auth.initiator {
        rustls::ClientConnection::new(
            client(auth, UDP_ALPN)?,
            ServerName::try_from("peer.invalid")?,
        )?
        .into()
    } else {
        rustls::ServerConnection::new(server(auth, UDP_ALPN)?)?.into()
    })
}
