//! Security interface for the data exchange in the German health and social
//! sector (Gemeinsame Grundsätze Technik, Anlage 16 "SECON").
//!
//! Messages are first signed (`SignedData`, RSASSA-PSS with SHA-256) and then
//! encrypted (`EnvelopedData`, RSAES-OAEP key transport, AES-256-CBC content).
//!
//! Trust decisions (certificate chain, revocation lists) are not made here;
//! they belong to the PKI layer that supplies the certificates.

pub mod algorithms;
mod enveloped;
mod error;
mod signed;

pub use enveloped::{decrypt, encrypt, encrypt_with_rng};
pub use error::SeconError;
pub use signed::{Signer, Verified, sign, sign_with_rng, verify};

use x509_cert::Certificate;

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, SeconError>;

/// Signs `content` as `signer` and encrypts it for `recipients`.
///
/// This is the format expected by the Datenannahmestellen for payload files.
pub fn seal(content: &[u8], signer: &Signer<'_>, recipients: &[Certificate]) -> Result<Vec<u8>> {
    let mut rng = rand::rng();
    let signed = sign_with_rng(&mut rng, content, signer)?;
    encrypt_with_rng(&mut rng, &signed, recipients)
}

/// Decrypts a sealed message and verifies the inner signature.
pub fn open(message: &[u8], certificate: &Certificate, key: &rsa::PrivateKey) -> Result<Verified> {
    let signed = decrypt(message, certificate, key)?;
    verify(&signed)
}
