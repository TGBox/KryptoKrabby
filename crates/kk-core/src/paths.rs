use std::fs;
use std::path::{Path, PathBuf};

use crate::{CoreError, Result};

/// Layout of the application data folder (`%APPDATA%\KryptoKrabby`).
#[derive(Debug, Clone)]
pub struct DataDir {
    root: PathBuf,
}

impl DataDir {
    /// The default folder below `%APPDATA%` (or `$HOME/.config` elsewhere).
    pub fn default_location() -> Result<Self> {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .ok_or_else(|| CoreError::Settings("kein Benutzerverzeichnis gefunden".into()))?;
        Self::at(base.join("KryptoKrabby"))
    }

    /// Uses `root` as data folder and creates the sub folders.
    pub fn at(root: impl Into<PathBuf>) -> Result<Self> {
        let dir = Self { root: root.into() };
        for sub in [dir.trust_dir(), dir.identity_dir(), dir.cost_carrier_dir()] {
            fs::create_dir_all(&sub).map_err(|e| CoreError::io(&sub, e))?;
        }
        Ok(dir)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn settings_file(&self) -> PathBuf {
        self.root.join("einstellungen.toml")
    }

    pub fn journal_file(&self) -> PathBuf {
        self.root.join("journal.sqlite")
    }

    pub fn trust_dir(&self) -> PathBuf {
        self.root.join("itsg")
    }

    pub fn acceptance_list_file(&self) -> PathBuf {
        self.trust_dir().join("annahme-rsa4096.key")
    }

    pub fn crl_file(&self) -> PathBuf {
        self.trust_dir().join("sperrliste-le-rsa4096.crl")
    }

    pub fn identity_dir(&self) -> PathBuf {
        self.root.join("schluessel")
    }

    pub fn key_file(&self) -> PathBuf {
        self.identity_dir().join("privater-schluessel.pem")
    }

    pub fn certificate_file(&self) -> PathBuf {
        self.identity_dir().join("zertifikat.p7c")
    }

    pub fn cost_carrier_dir(&self) -> PathBuf {
        self.root.join("kostentraeger")
    }
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| CoreError::io(path, e))
}

pub(crate) fn write(path: &Path, data: &[u8]) -> Result<()> {
    // Write to a temporary file first so a crash never leaves a truncated file.
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data).map_err(|e| CoreError::io(&tmp, e))?;
    fs::rename(&tmp, path).map_err(|e| CoreError::io(path, e))
}
