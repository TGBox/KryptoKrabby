use thiserror::Error;

/// Errors of the application core. Messages are shown to the user (German).
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("Einstellungen: {0}")]
    Settings(String),
    #[error("Dateizugriff {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("Passwortspeicher: {0}")]
    Secrets(String),
    #[error("Nutzdatei: {0}")]
    Payload(String),
    #[error("Kostenträgerdatei: {0}")]
    CostCarrier(#[from] kk_ktr::KtrError),
    #[error("Zertifikat: {0}")]
    Pki(#[from] kk_pki::PkiError),
    #[error("Verschlüsselung: {0}")]
    Secon(#[from] kk_secon::SeconError),
    #[error("Auftragsdatei: {0}")]
    Auftrag(#[from] kk_auftrag::AuftragError),
    #[error("E-Mail: {0}")]
    Transport(#[from] kk_transport::TransportError),
    #[error("Journal: {0}")]
    Journal(#[from] kk_journal::JournalError),
    #[error("Download: {0}")]
    Download(String),
    #[error("{0}")]
    Missing(String),
}

impl CoreError {
    pub(crate) fn io(path: &std::path::Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.display().to_string(),
            source,
        }
    }
}
