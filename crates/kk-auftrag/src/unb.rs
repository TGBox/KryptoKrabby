//! Reads the interchange header (UNB) of a § 302 payload file.
//!
//! Only the header is interpreted; the billing messages themselves are
//! produced and checked by the practice software.

use chrono::NaiveDateTime;

use crate::{AuftragError, Ik, Mode, Result};

/// Test indicator of the UNB segment (field 0035).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestIndicator {
    /// `0`: test file.
    Test,
    /// `1`: trial file ("Erprobungsdatei").
    Erprobung,
    /// `2`: production file.
    Echt,
}

impl TestIndicator {
    /// Transmission mode that matches the indicator.
    ///
    /// Only production files are sent as `ESOL0`; test and trial files use `TSOL0`.
    pub fn mode(self) -> Mode {
        match self {
            Self::Echt => Mode::Echt,
            Self::Test | Self::Erprobung => Mode::Test,
        }
    }
}

/// The routing-relevant content of the UNB segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnbHeader {
    /// IK of the sending party (S002).
    pub sender: Ik,
    /// IK of the data acceptance point with decryption authority (S003).
    pub receiver: Ik,
    /// Creation date and time of the file (S004).
    pub created: NaiveDateTime,
    /// Interchange control reference (0020), first five characters.
    pub reference: String,
    /// Logical file name (0026), e.g. `SL345678S12`.
    pub logical_file_name: String,
    /// Test indicator (0035).
    pub test_indicator: TestIndicator,
}

struct Separators {
    component: u8,
    element: u8,
    release: u8,
    segment: u8,
}

impl Default for Separators {
    fn default() -> Self {
        Self {
            component: b':',
            element: b'+',
            release: b'?',
            segment: b'\'',
        }
    }
}

fn invalid(msg: &str) -> AuftragError {
    AuftragError::InvalidPayload(msg.to_owned())
}

/// Splits one segment into data elements, each split into components.
fn split_segment(segment: &[u8], sep: &Separators) -> Vec<Vec<String>> {
    let mut elements = Vec::new();
    let mut components = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for &byte in segment {
        if escaped {
            current.push(char::from(byte));
            escaped = false;
        } else if byte == sep.release {
            escaped = true;
        } else if byte == sep.component {
            components.push(std::mem::take(&mut current));
        } else if byte == sep.element {
            components.push(std::mem::take(&mut current));
            elements.push(std::mem::take(&mut components));
        } else {
            // ISO 8859-1 maps bytes 1:1 to the first 256 Unicode code points.
            current.push(char::from(byte));
        }
    }
    components.push(current);
    elements.push(components);
    elements
}

fn first_segment(payload: &[u8], sep: &Separators) -> Result<Vec<u8>> {
    let mut escaped = false;
    for (index, &byte) in payload.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if byte == sep.release {
            escaped = true;
        } else if byte == sep.segment {
            return Ok(payload[..index].to_vec());
        }
    }
    Err(invalid("Segmentende des UNB fehlt"))
}

fn component(elements: &[Vec<String>], element: usize, comp: usize) -> Option<&str> {
    elements
        .get(element)
        .and_then(|c| c.get(comp))
        .map(String::as_str)
}

impl UnbHeader {
    /// Parses the UNB segment at the start of `payload` (an optional UNA is honoured).
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let payload = payload.trim_ascii_start();
        let (sep, rest) = match payload.strip_prefix(b"UNA") {
            Some(una) if una.len() >= 6 => (
                Separators {
                    component: una[0],
                    element: una[1],
                    release: una[3],
                    segment: una[5],
                },
                una[6..].trim_ascii_start(),
            ),
            Some(_) => return Err(invalid("UNA-Segment unvollständig")),
            None => (Separators::default(), payload),
        };

        let segment = first_segment(rest, &sep)?;
        let elements = split_segment(&segment, &sep);
        if component(&elements, 0, 0) != Some("UNB") {
            return Err(invalid("Datei beginnt nicht mit einem UNB-Segment"));
        }

        let sender = component(&elements, 2, 0)
            .ok_or_else(|| invalid("Absender fehlt"))?
            .parse()?;
        let receiver = component(&elements, 3, 0)
            .ok_or_else(|| invalid("Empfänger fehlt"))?
            .parse()?;

        let date = component(&elements, 4, 0).unwrap_or_default();
        let time = component(&elements, 4, 1).unwrap_or_default();
        let created = NaiveDateTime::parse_from_str(&format!("{date}{time}"), "%Y%m%d%H%M")
            .map_err(|_| invalid("Erstellungsdatum ungültig (erwartet JJJJMMTT:HHMM)"))?;

        let reference: String = component(&elements, 5, 0)
            .filter(|r| !r.is_empty())
            .ok_or_else(|| invalid("Datenaustauschreferenz fehlt"))?
            .chars()
            .take(5)
            .collect();

        let logical_file_name: String = component(&elements, 7, 0)
            .filter(|n| n.len() >= 11)
            .ok_or_else(|| invalid("Anwendungsreferenz (logischer Dateiname) fehlt"))?
            .chars()
            .take(11)
            .collect();

        let test_indicator = match component(&elements, 8, 0) {
            Some("0") => TestIndicator::Test,
            Some("1") => TestIndicator::Erprobung,
            Some("2") => TestIndicator::Echt,
            _ => return Err(invalid("Testindikator fehlt oder ist ungültig")),
        };

        Ok(Self {
            sender,
            receiver,
            created,
            reference,
            logical_file_name,
            test_indicator,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] =
        b"UNB+UNOC:3+123456789+109900019+20261208:1430+00042+B+SL345678S11+2'UNH+00001+SLGA:22:0:0'";

    #[test]
    fn parses_header() {
        let unb = UnbHeader::parse(SAMPLE).unwrap();
        assert_eq!(unb.sender.as_str(), "123456789");
        assert_eq!(unb.receiver.as_str(), "109900019");
        assert_eq!(unb.created.to_string(), "2026-12-08 14:30:00");
        assert_eq!(unb.reference, "00042");
        assert_eq!(unb.logical_file_name, "SL345678S11");
        assert_eq!(unb.test_indicator, TestIndicator::Echt);
        assert_eq!(unb.test_indicator.mode(), Mode::Echt);
    }

    #[test]
    fn honours_una_and_release_character() {
        let payload =
            b"UNA:+.? 'UNB+UNOC:3+123456789+109900019+20261208:1430+00042+B+SL345678S11+0'";
        let unb = UnbHeader::parse(payload).unwrap();
        assert_eq!(unb.test_indicator.mode(), Mode::Test);
    }

    #[test]
    fn rejects_other_files() {
        assert!(UnbHeader::parse(b"Hallo Welt").is_err());
        assert!(UnbHeader::parse(b"UNH+00001+SLGA:22:0:0'").is_err());
    }
}
