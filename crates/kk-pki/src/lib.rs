//! Certificates for the GKV data exchange: ITSG trust center lists, revocation
//! lists, chain validation, and the own key pair (generation, PKCS#10 request,
//! certificate import, password-protected storage).

mod error;
pub mod identity;
mod signature;
pub mod trust;

pub use error::PkiError;
pub use identity::{Identity, RequestSubject};
pub use trust::{ITSG_ROOT_FINGERPRINTS, TrustStore, ik_of, parse_crl, parse_key_list};

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, PkiError>;

/// Download location of the acceptance point certificates (RSA 4096).
pub const ITSG_ACCEPTANCE_LIST_URL: &str =
    "https://trustcenter-data.itsg.de/dale/annahme-rsa4096.key";

/// Download location of the revocation list of the ITSG CA for care providers.
pub const ITSG_CRL_URL: &str = "https://trustcenter-data.itsg.de/dale/sperrliste-le-rsa4096.crl";
