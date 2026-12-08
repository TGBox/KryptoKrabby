//! File naming according to Anhang 1 zur Technischen Anlage 1 (§ 302 SGB V).

use std::fmt;

/// Real or test transmission (first letter of the physical file name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Production data ("E").
    Echt,
    /// Test data ("T").
    Test,
}

impl Mode {
    /// Procedure identifier ("Verfahrenskennung") written to the order file.
    pub fn verfahrenskennung(self) -> &'static str {
        match self {
            Self::Echt => "ESOL0",
            Self::Test => "TSOL0",
        }
    }
}

/// Sequential transfer number (000 to 999) between two communication partners.
///
/// It is incremented after every successful transmission and wraps from 999 to 0.
/// A failed transmission keeps its number for the retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct TransferNumber(u16);

impl TransferNumber {
    /// Largest transfer number.
    pub const MAX: u16 = 999;

    /// Creates a transfer number, `None` if it exceeds 999.
    pub fn new(value: u16) -> Option<Self> {
        (value <= Self::MAX).then_some(Self(value))
    }

    /// Numeric value.
    pub fn value(self) -> u16 {
        self.0
    }

    /// The number to use after a successful transmission.
    pub fn next(self) -> Self {
        if self.0 >= Self::MAX {
            Self(0)
        } else {
            Self(self.0 + 1)
        }
    }
}

impl fmt::Display for TransferNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:03}", self.0)
    }
}

/// Physical file name of the payload, e.g. `ESOL0123`.
///
/// The order file carries the same name with the extension `.AUF`.
pub fn physical_file_name(mode: Mode, transfer: TransferNumber) -> String {
    format!("{}{}", mode.verfahrenskennung(), transfer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_physical_names() {
        let n = TransferNumber::new(7).unwrap();
        assert_eq!(physical_file_name(Mode::Echt, n), "ESOL0007");
        assert_eq!(physical_file_name(Mode::Test, n), "TSOL0007");
    }

    #[test]
    fn transfer_number_wraps_after_999() {
        assert_eq!(TransferNumber::new(998).unwrap().next().value(), 999);
        assert_eq!(TransferNumber::new(999).unwrap().next().value(), 0);
        assert!(TransferNumber::new(1000).is_none());
    }
}
