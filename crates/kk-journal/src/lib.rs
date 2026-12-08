//! Transmission journal (Anhang 1 zur TA 1, 4.5; TA 1, 2.2): documents every
//! transmission and reply for at least two years, keeps a backup copy of each
//! payload until it is paid and manages the transfer numbers.

mod error;
mod journal;
mod schema;

pub use error::JournalError;
pub use journal::{Journal, NewTransmission, Status, Transmission};

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, JournalError>;
