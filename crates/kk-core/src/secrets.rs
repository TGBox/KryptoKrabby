use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::{CoreError, Result};

const SERVICE: &str = "KryptoKrabby";

/// Secrets kept in the Windows Credential Manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Secret {
    SmtpPassword,
    ImapPassword,
    KeyPassphrase,
}

impl Secret {
    fn user(self) -> &'static str {
        match self {
            Self::SmtpPassword => "smtp",
            Self::ImapPassword => "imap",
            Self::KeyPassphrase => "schluessel",
        }
    }
}

/// Access to the operating system's credential store, or an in-memory store for tests.
#[derive(Debug, Clone, Default)]
pub struct Secrets {
    memory: Option<Arc<Mutex<HashMap<&'static str, String>>>>,
}

impl Secrets {
    /// Uses the Windows Credential Manager (or the platform's equivalent).
    pub fn system() -> Self {
        Self { memory: None }
    }

    /// Keeps secrets in memory only.
    pub fn in_memory() -> Self {
        Self {
            memory: Some(Arc::default()),
        }
    }

    fn with_memory<T>(
        &self,
        f: impl FnOnce(&mut HashMap<&'static str, String>) -> T,
    ) -> Option<Result<T>> {
        let memory = self.memory.as_ref()?;
        Some(
            memory
                .lock()
                .map(|mut m| f(&mut m))
                .map_err(|_| CoreError::Secrets("in-memory store poisoned".into())),
        )
    }

    fn entry(secret: Secret) -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, secret.user()).map_err(|e| CoreError::Secrets(e.to_string()))
    }

    /// Reads a secret; `None` if it was never stored.
    pub fn get(&self, secret: Secret) -> Result<Option<String>> {
        if let Some(result) = self.with_memory(|m| m.get(secret.user()).cloned()) {
            return result;
        }
        match Self::entry(secret)?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(CoreError::Secrets(e.to_string())),
        }
    }

    /// Stores a secret; an empty value deletes it.
    pub fn set(&self, secret: Secret, value: &str) -> Result<()> {
        if let Some(result) = self.with_memory(|m| {
            if value.is_empty() {
                m.remove(secret.user());
            } else {
                m.insert(secret.user(), value.to_owned());
            }
        }) {
            return result;
        }
        let entry = Self::entry(secret)?;
        let result = if value.is_empty() {
            match entry.delete_credential() {
                Err(keyring::Error::NoEntry) => Ok(()),
                other => other,
            }
        } else {
            entry.set_password(value)
        };
        result.map_err(|e| CoreError::Secrets(e.to_string()))
    }
}
