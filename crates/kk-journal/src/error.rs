use thiserror::Error;

/// Errors of the transmission journal.
#[derive(Debug, Error)]
pub enum JournalError {
    /// The database reported an error.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    /// A stored value could not be interpreted.
    #[error("corrupt journal entry: {0}")]
    Corrupt(String),
    /// The requested entry does not exist.
    #[error("no transmission with id {0}")]
    NotFound(i64),
}
