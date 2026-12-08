use thiserror::Error;

/// Errors of the security interface.
#[derive(Debug, Error)]
pub enum SeconError {
    /// ASN.1 encoding or decoding failed.
    #[error("ASN.1-Kodierung fehlerhaft: {0}")]
    Asn1(#[from] der::Error),

    /// An RSA operation failed.
    #[error("RSA-Operation fehlgeschlagen: {0}")]
    Rsa(#[from] rsa::Error),

    /// A public key could not be read from a certificate.
    #[error("Öffentlicher Schlüssel im Zertifikat ist ungültig: {0}")]
    PublicKey(#[from] spki::Error),

    /// The message has an unexpected structure or uses unsupported algorithms.
    #[error("Nachricht entspricht nicht der Security-Schnittstelle: {0}")]
    Profile(&'static str),

    /// None of the recipient infos addresses the given certificate.
    #[error("Die Nachricht ist nicht für dieses Zertifikat verschlüsselt")]
    NotARecipient,

    /// Content decryption failed (wrong key or corrupted data).
    #[error("Entschlüsselung fehlgeschlagen")]
    Decryption,

    /// The signature does not match the content.
    #[error("Signatur ist ungültig")]
    InvalidSignature,

    /// No recipient was given for encryption.
    #[error("Kein Empfängerzertifikat angegeben")]
    NoRecipients,

    /// The operating system random number generator failed.
    #[error("Zufallszahlengenerator nicht verfügbar")]
    Random,
}
