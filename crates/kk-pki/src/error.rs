use thiserror::Error;

/// Errors of the PKI layer.
#[derive(Debug, Error)]
pub enum PkiError {
    /// ASN.1 encoding or decoding failed.
    #[error("ASN.1-Kodierung fehlerhaft: {0}")]
    Asn1(#[from] der::Error),

    /// Base64 content of a key list could not be decoded.
    #[error("Base64-Inhalt der Zertifikatsliste ist ungültig")]
    Base64,

    /// An RSA operation failed.
    #[error("RSA-Operation fehlgeschlagen: {0}")]
    Rsa(#[from] rsa::Error),

    /// A key could not be read or written.
    #[error("Schlüssel konnte nicht gelesen oder geschrieben werden: {0}")]
    Pkcs8(#[from] pkcs8::Error),

    /// A public key structure is invalid.
    #[error("Öffentlicher Schlüssel ungültig: {0}")]
    PublicKey(#[from] spki::Error),

    /// Building a certificate request failed.
    #[error("Zertifizierungsantrag konnte nicht erstellt werden: {0}")]
    Request(#[from] x509_cert::builder::Error),

    /// A signature algorithm other than RSASSA-PSS / SHA-256 RSA is used.
    #[error("Signaturverfahren {0} wird nicht unterstützt")]
    UnsupportedAlgorithm(String),

    /// A certificate or revocation list signature is invalid.
    #[error("Signatur von „{0}“ ist ungültig")]
    BadSignature(String),

    /// No issuer could be found that leads to a pinned trust anchor.
    #[error("Zertifikat „{0}“ lässt sich nicht bis zu einer vertrauenswürdigen Wurzel prüfen")]
    UntrustedChain(String),

    /// A certificate in the chain is not valid at the given time.
    #[error("Zertifikat „{0}“ ist abgelaufen oder noch nicht gültig")]
    Expired(String),

    /// A certificate is listed on a revocation list.
    #[error("Zertifikat „{0}“ ist gesperrt")]
    Revoked(String),

    /// No current revocation list of the issuer is available.
    #[error("Keine aktuelle Sperrliste für „{0}“ vorhanden")]
    MissingCrl(String),

    /// No usable certificate exists for the given IK.
    #[error("Kein gültiges Zertifikat für IK {0} gefunden")]
    NoCertificateForIk(String),

    /// The private key does not match the certificate.
    #[error("Privater Schlüssel passt nicht zum Zertifikat")]
    KeyMismatch,

    /// The certification reply contains no certificate for the key.
    #[error("Zertifizierungsantwort enthält kein Zertifikat zum eigenen Schlüssel")]
    NoMatchingCertificate,
}
