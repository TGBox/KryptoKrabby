use std::fmt;
use std::str::FromStr;

use crate::AuftragError;

/// Institutionskennzeichen: a 9 digit identifier of a care provider,
/// health insurance or data acceptance point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ik([u8; 9]);

impl Ik {
    /// Returns the IK as string slice.
    pub fn as_str(&self) -> &str {
        // Only ASCII digits are ever stored.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

    /// Digits 3 to 8 (1-based), used in the logical file name.
    pub fn file_name_part(&self) -> &str {
        &self.as_str()[2..8]
    }
}

impl FromStr for Ik {
    type Err = AuftragError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let bytes = value.trim().as_bytes();
        let digits: [u8; 9] = bytes
            .try_into()
            .map_err(|_| AuftragError::InvalidIk(value.to_owned()))?;
        if digits.iter().all(u8::is_ascii_digit) {
            Ok(Self(digits))
        } else {
            Err(AuftragError::InvalidIk(value.to_owned()))
        }
    }
}

impl fmt::Display for Ik {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_ik() {
        let ik: Ik = "123456789".parse().unwrap();
        assert_eq!(ik.as_str(), "123456789");
        assert_eq!(ik.file_name_part(), "345678");
    }

    #[test]
    fn rejects_invalid_ik() {
        assert!("12345678".parse::<Ik>().is_err());
        assert!("12345678X".parse::<Ik>().is_err());
        assert!("1234567890".parse::<Ik>().is_err());
    }
}
