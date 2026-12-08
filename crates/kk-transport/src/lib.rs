//! E-mail transport for § 302 SGB V billing files (GGT Anlage 7):
//! building and sending the submission mail via SMTP and retrieving the
//! replies of the acceptance points via IMAP.

mod config;
mod error;
mod imap_inbox;
mod outgoing;
mod reply;
mod smtp;

pub use config::{Security, ServerConfig};
pub use error::TransportError;
pub use imap_inbox::{RawMessage, ReplyInbox};
pub use outgoing::{
    ITSG_REQUEST_ADDRESS, SenderContact, Submission, build_certificate_request, build_message,
};
pub use reply::{Reply, ReplyKind, ReplySubject, parse_reply, parse_subject};
pub use smtp::{send, test_smtp};

/// Re-export of the e-mail message type produced by [`build_message`].
pub use lettre::Message;

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, TransportError>;
