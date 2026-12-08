use thiserror::Error;

/// Errors of the e-mail transport.
#[derive(Debug, Error)]
pub enum TransportError {
    /// An e-mail address could not be parsed.
    #[error("invalid e-mail address {address:?}: {reason}")]
    Address { address: String, reason: String },
    /// The submission does not match its order file.
    #[error("inconsistent submission: {0}")]
    Inconsistent(String),
    /// The e-mail message could not be built.
    #[error("cannot build e-mail: {0}")]
    Message(String),
    /// Sending via SMTP failed.
    #[error("SMTP error: {0}")]
    Smtp(String),
    /// Talking to the IMAP server failed.
    #[error("IMAP error: {0}")]
    Imap(String),
    /// The order file is invalid.
    #[error(transparent)]
    Auftrag(#[from] kk_auftrag::AuftragError),
}
