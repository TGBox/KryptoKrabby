//! Application core of KryptoKrabby: settings, secrets and the workflow from a
//! payload file of the practice software to a sent and journaled transmission.

mod error;
mod paths;
mod secrets;
mod settings;
mod workspace;

pub use error::CoreError;
pub use paths::DataDir;
pub use secrets::{Secret, Secrets};
pub use settings::{MailServer, ServerSecurity, Settings};
pub use workspace::{IdentityStatus, Prepared, ReplyOutcome, TrustStatus, Workspace, mode_label};

pub use kk_pki::RequestSubject;
pub use kk_transport::ITSG_REQUEST_ADDRESS;

pub use kk_journal::{Status, Transmission};

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, CoreError>;
