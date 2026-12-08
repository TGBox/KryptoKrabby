use thiserror::Error;

/// Errors of the order file and naming layer.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuftragError {
    /// An institution code is not a 9 digit number.
    #[error("Ungültiges Institutionskennzeichen: „{0}“ (erwartet 9 Ziffern)")]
    InvalidIk(String),

    /// A value does not fit into its fixed-width field.
    #[error("Feld {field} ist zu lang (höchstens {max} Zeichen)")]
    FieldTooLong {
        /// Name of the field.
        field: &'static str,
        /// Maximum length.
        max: usize,
    },

    /// A value contains characters outside ISO 8859-1.
    #[error("Feld {0} enthält Zeichen außerhalb von ISO 8859-1")]
    NotLatin1(&'static str),

    /// A number does not fit into its numeric field.
    #[error("Wert für Feld {0} ist zu groß")]
    NumberTooLarge(&'static str),

    /// An order file read from disk or mail is malformed.
    #[error("Auftragsdatei ungültig: {0}")]
    InvalidAuftrag(String),

    /// The payload does not start with a valid UNB segment.
    #[error("Nutzdatei ungültig: {0}")]
    InvalidPayload(String),
}
