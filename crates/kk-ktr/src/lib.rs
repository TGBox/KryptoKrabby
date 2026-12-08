//! Cost carrier files ("Kostenträgerdateien", Anhang 3 zur TA 1, § 302 SGB V):
//! parsing and routing of billing files to the data acceptance points.

mod edifact;
mod model;
mod routing;

pub use model::{Address, DfuChannel, Institution, Link, LinkKind, Transmission};
pub use routing::{CostCarrierDirectory, Route};

use thiserror::Error;

/// Errors of the cost carrier layer.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum KtrError {
    /// The file is not a valid cost carrier file.
    #[error("Kostenträgerdatei ungültig: {0}")]
    InvalidFile(String),

    /// The IK is not listed in any loaded cost carrier file.
    #[error("IK {0} ist in keiner Kostenträgerdatei enthalten")]
    UnknownIk(String),

    /// The acceptance point has no e-mail address for § 302 billing.
    #[error("Für die Datenannahmestelle {0} ist keine E-Mail-Adresse hinterlegt")]
    NoEmailAddress(String),

    /// No acceptance point with decryption authority is linked.
    #[error("Für IK {0} ist keine Datenannahmestelle mit Entschlüsselungsbefugnis hinterlegt")]
    NoAcceptancePoint(String),
}

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, KtrError>;
