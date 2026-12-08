use std::path::Path;

use kk_transport::{Security, SenderContact, ServerConfig};
use serde::{Deserialize, Serialize};

use crate::{CoreError, Result, paths};

/// Transport security as stored in the settings file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerSecurity {
    #[default]
    Tls,
    StartTls,
}

/// Mail server settings without password.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MailServer {
    pub host: String,
    pub port: u16,
    pub security: ServerSecurity,
    pub username: String,
}

impl MailServer {
    pub(crate) fn config(&self, password: String) -> ServerConfig {
        ServerConfig {
            host: self.host.trim().to_owned(),
            port: self.port,
            security: match self.security {
                ServerSecurity::Tls => Security::Tls,
                ServerSecurity::StartTls => Security::StartTls,
            },
            username: self.username.trim().to_owned(),
            password,
        }
    }
}

/// User settings, stored as TOML in the data folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// IK of the practice (sender).
    pub ik: String,
    pub company: String,
    pub contact_person: String,
    pub phone: String,
    pub fax: String,
    /// Sender address of the submission mails.
    pub email: String,
    pub smtp: MailServer,
    pub imap: MailServer,
    /// IMAP folder receiving the replies.
    pub imap_folder: String,
    /// Folder the practice software writes payload files to.
    pub outbox_dir: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            ik: String::new(),
            company: String::new(),
            contact_person: String::new(),
            phone: String::new(),
            fax: String::new(),
            email: String::new(),
            smtp: MailServer {
                port: 465,
                ..MailServer::default()
            },
            imap: MailServer {
                port: 993,
                ..MailServer::default()
            },
            imap_folder: "INBOX".to_owned(),
            outbox_dir: String::new(),
        }
    }
}

impl Settings {
    /// Loads the settings, or the defaults if the file does not exist yet.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = paths::read(path)?;
        let text = String::from_utf8(bytes).map_err(|e| CoreError::Settings(e.to_string()))?;
        toml::from_str(&text).map_err(|e| CoreError::Settings(e.to_string()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).map_err(|e| CoreError::Settings(e.to_string()))?;
        paths::write(path, text.as_bytes())
    }

    pub(crate) fn contact(&self) -> SenderContact {
        SenderContact {
            company: self.company.clone(),
            contact_person: self.contact_person.clone(),
            email: self.email.clone(),
            phone: self.phone.clone(),
            fax: self.fax.clone(),
        }
    }
}
