//! Order file ("Auftragsdatei", GGT Anlage 2), file naming and payload header
//! inspection for the billing procedure of "Sonstige Leistungserbringer"
//! according to § 302 SGB V.

mod auftrag;
mod error;
mod ik;
mod naming;
mod unb;

pub use auftrag::{AUFTRAG_LEN, Auftragssatz, EncryptionMode};
pub use error::AuftragError;
pub use ik::Ik;
pub use naming::{Mode, TransferNumber, physical_file_name};
pub use unb::{TestIndicator, UnbHeader};

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, AuftragError>;
