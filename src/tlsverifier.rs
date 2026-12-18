//! Shared rustls certificate verifiers and SPKI pin computation, used by the
//! async backend's eager (ProxyClient/ProxyServer) TLS paths and the race
//! relay client.

use std::sync::{Arc, OnceLock};

// rustls is pulled in transitively and re-exported by tokio-rustls
use tokio_rustls::rustls;

use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use crate::error;

/// The process-wide rustls crypto provider selected by our features.
pub fn crypto_provider() -> &'static Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

    PROVIDER.get_or_init(|| {
        #[cfg(feature = "ring")]
        use rustls::crypto::ring as provider;
        #[cfg(feature = "aws-lc-rs")]
        use rustls::crypto::aws_lc_rs as provider;

        // The ring provider is deprecated by rustls >= 0.23.48 for lacking
        // post-quantum key exchange groups; we keep it deliberately, because
        // the BoringTun device linked into the same process uses ring as its
        // only crypto provider and the two must share one.
        #[allow(deprecated)]
        Arc::new(provider::default_provider())
    })
}

/// Wraps `content` in a DER SEQUENCE (tag 0x30) header, this is what webpki strips off.
pub fn der_wrap_sequence(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(0x30);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(feature = "ring")]
pub fn sha256(data: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, data).as_ref().to_vec()
}

#[cfg(feature = "aws-lc-rs")]
pub fn sha256(data: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref().to_vec()
}

/// Computes the `sha256//...` SPKI pin of a certificate: the SHA-256 digest of
/// its SubjectPublicKeyInfo, base64-encoded — the same value curl's
/// --pinnedpubkey (and openssl) hash, and what Java's
/// certificate.getPublicKey().getEncoded() yields.
pub fn spki_pin(cert: &CertificateDer<'_>) -> error::Result<String> {
    // we aren't validating a chain at all here, we only parse the leaf cert
    // to extract its SubjectPublicKeyInfo
    let anchor = webpki::anchor_from_trusted_cert(cert)
        .map_err(|e| error::Error::new(&format!("invalid certificate: {}", e)))?;

    // webpki returns the contents of the SubjectPublicKeyInfo SEQUENCE without
    // the outer SEQUENCE tag+length header, re-add it to get the full DER
    // that curl (and openssl) hash into a pinnedpubkey
    let pubkey = der_wrap_sequence(anchor.subject_public_key_info.as_ref());
    let digest = sha256(&pubkey);
    Ok(["sha256//", &base64::engine::general_purpose::STANDARD.encode(digest)].concat())
}

/// Accepts the peer certificate unconditionally at the TLS layer, subject to
/// MITM, like the old Java trust-all TrustManager. The handshake signatures
/// are still verified against the presented certificate, which is what any
/// real TLS stack does (the trust manager only handles anchoring). Pinning,
/// when configured, is enforced either by [`PinnedpubkeyCertVerifier`] during
/// the handshake, or after the handshake by the caller.
#[derive(Debug)]
pub struct DummyCertVerifier {
    pub provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for DummyCertVerifier {
    fn verify_server_cert(&self,
                          _end_entity: &CertificateDer<'_>,
                          _intermediates: &[CertificateDer<'_>],
                          _server_name: &ServerName<'_>,
                          _ocsp_response: &[u8],
                          _now: UnixTime) -> core::result::Result<ServerCertVerified, rustls::Error> {
        // verify nothing, subject to MITM
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self,
                              message: &[u8],
                              cert: &CertificateDer<'_>,
                              dss: &DigitallySignedStruct) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self,
                              message: &[u8],
                              cert: &CertificateDer<'_>,
                              dss: &DigitallySignedStruct) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Like [`DummyCertVerifier`], but additionally requires the leaf
/// certificate's SPKI to match one of the pinned keys (a `;`-separated list
/// of `sha256//...` pins). A mismatch fails the handshake.
#[derive(Debug)]
pub struct PinnedpubkeyCertVerifier {
    pub pinnedpubkey: String,
    pub signature_verifier: DummyCertVerifier,
}

impl ServerCertVerifier for PinnedpubkeyCertVerifier {
    fn verify_server_cert(&self,
                          end_entity: &CertificateDer<'_>,
                          _intermediates: &[CertificateDer<'_>],
                          _server_name: &ServerName<'_>,
                          _ocsp_response: &[u8],
                          _now: UnixTime) -> core::result::Result<ServerCertVerified, rustls::Error> {
        // we aren't validating a chain at all here, we only parse the leaf
        // cert to extract its SubjectPublicKeyInfo and compare it against
        // the pinned keys
        let cert = webpki::anchor_from_trusted_cert(end_entity)
            .map_err(|e| rustls::Error::General(format!("invalid certificate: {}", e)))?;

        let pubkey = der_wrap_sequence(cert.subject_public_key_info.as_ref());
        let pubkey = sha256(&pubkey);
        let pubkey = base64::engine::general_purpose::STANDARD.encode(pubkey);
        let pubkey = ["sha256//", &pubkey].join("");

        for key in self.pinnedpubkey.split(";") {
            if key == pubkey {
                return Ok(ServerCertVerified::assertion());
            }
        }

        Err(rustls::Error::General(format!("pubkey '{}' not found in allowed list '{}'", pubkey, self.pinnedpubkey)))
    }

    fn verify_tls12_signature(&self,
                              message: &[u8],
                              cert: &CertificateDer<'_>,
                              dss: &DigitallySignedStruct) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.signature_verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self,
                              message: &[u8],
                              cert: &CertificateDer<'_>,
                              dss: &DigitallySignedStruct) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.signature_verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signature_verifier.supported_verify_schemes()
    }
}
