//! Order file ("Auftragssatz", GGT Anlage 2, version 01): one fixed record of
//! 348 bytes in ISO 8859-1.

use chrono::NaiveDateTime;

use crate::{AuftragError, Ik, Mode, Result, TransferNumber};

/// Length of the order record in bytes.
pub const AUFTRAG_LEN: usize = 348;

const TIMESTAMP_FORMAT: &str = "%Y%m%d%H%M%S";

/// Combination of the fields VERSCHLUESSELUNGSART and ELEKTRONISCHE_UNTERSCHRIFT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionMode {
    /// `00` + `00`: neither encrypted nor signed.
    None,
    /// `03` + `03`: signed and encrypted as PKCS#7 (the normal case).
    Pkcs7,
}

/// Content of an order file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auftragssatz {
    /// Real or test transmission; gives the VERFAHREN_KENNUNG.
    pub mode: Mode,
    /// TRANSFER_NUMMER.
    pub transfer_number: TransferNumber,
    /// ABSENDER_EIGNER: the party that signs and encrypts.
    pub sender_owner: Ik,
    /// ABSENDER_PHYSIKALISCH: the party that actually sends.
    pub sender_physical: Ik,
    /// EMPFAENGER_NUTZER: data acceptance point with decryption authority.
    pub receiver_user: Ik,
    /// EMPFAENGER_PHYSIKALISCH: next physical receiver.
    pub receiver_physical: Ik,
    /// DATEINAME: logical file name from the UNB segment (11 characters).
    pub logical_file_name: String,
    /// DATUM_ERSTELLUNG.
    pub created: NaiveDateTime,
    /// DATUM_UEBERTRAGUNG_GESENDET.
    pub sent: NaiveDateTime,
    /// DATEIGROESSE_NUTZDATEN: plain payload size.
    pub payload_size: u64,
    /// DATEIGROESSE_UEBERTRAGUNG: size after signing and encryption.
    pub transfer_size: u64,
    /// VERSCHLUESSELUNGSART / ELEKTRONISCHE_UNTERSCHRIFT.
    pub encryption: EncryptionMode,
    /// ZEICHENSATZ, e.g. `I8` or `I1`; take it from the UEM segment of the
    /// acceptance point in the Kostenträgerdatei.
    pub charset: String,
    /// E-MAIL-ADRESSE ABSENDER (optional, at most 70 characters).
    pub sender_email: Option<String>,
    /// FEHLER_NUMMER (only set in files returned by an acceptance point).
    pub error_number: u32,
    /// FEHLER_MASSNAHME (only set in files returned by an acceptance point).
    pub error_action: u32,
}

struct RecordWriter {
    buf: Vec<u8>,
}

impl RecordWriter {
    fn alnum(&mut self, field: &'static str, value: &str, len: usize) -> Result<()> {
        let mut bytes = Vec::with_capacity(len);
        for ch in value.chars() {
            let code = u32::from(ch);
            let byte = u8::try_from(code).map_err(|_| AuftragError::NotLatin1(field))?;
            bytes.push(byte);
        }
        if bytes.len() > len {
            return Err(AuftragError::FieldTooLong { field, max: len });
        }
        bytes.resize(len, b' ');
        self.buf.extend_from_slice(&bytes);
        Ok(())
    }

    fn num(&mut self, field: &'static str, value: u64, len: usize) -> Result<()> {
        let text = format!("{value:0len$}");
        if text.len() > len {
            return Err(AuftragError::NumberTooLarge(field));
        }
        self.buf.extend_from_slice(text.as_bytes());
        Ok(())
    }

    fn raw(&mut self, value: &str) {
        self.buf.extend_from_slice(value.as_bytes());
    }
}

impl Auftragssatz {
    /// Encodes the record as the 348 bytes of an order file.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = RecordWriter {
            buf: Vec::with_capacity(AUFTRAG_LEN),
        };
        // Part 1: general description.
        w.raw("500000"); // IDENTIFIKATOR
        w.raw("01"); // VERSION
        w.raw("00000348"); // LAENGE_AUFTRAG
        w.raw("000"); // SEQUENZ_NR: not segmented
        w.raw(self.mode.verfahrenskennung());
        w.raw(&self.transfer_number.to_string());
        w.alnum("VERFAHREN_KENNUNG_SPEZIFIKATION", "", 5)?;
        w.alnum("ABSENDER_EIGNER", self.sender_owner.as_str(), 15)?;
        w.alnum("ABSENDER_PHYSIKALISCH", self.sender_physical.as_str(), 15)?;
        w.alnum("EMPFAENGER_NUTZER", self.receiver_user.as_str(), 15)?;
        w.alnum(
            "EMPFAENGER_PHYSIKALISCH",
            self.receiver_physical.as_str(),
            15,
        )?;
        w.num("FEHLER_NUMMER", u64::from(self.error_number), 6)?;
        w.num("FEHLER_MASSNAHME", u64::from(self.error_action), 6)?;
        w.alnum("DATEINAME", &self.logical_file_name, 11)?;
        w.raw(&self.created.format(TIMESTAMP_FORMAT).to_string());
        w.raw(&self.sent.format(TIMESTAMP_FORMAT).to_string());
        w.raw("00000000000000"); // DATUM_UEBERTRAGUNG_EMPFANGEN_START
        w.raw("00000000000000"); // DATUM_UEBERTRAGUNG_EMPFANGEN_ENDE
        w.raw("000000"); // DATEIVERSION
        w.raw("0"); // KORREKTUR
        w.num("DATEIGROESSE_NUTZDATEN", self.payload_size, 12)?;
        w.num("DATEIGROESSE_UEBERTRAGUNG", self.transfer_size, 12)?;
        if self.charset.len() != 2 {
            return Err(AuftragError::FieldTooLong {
                field: "ZEICHENSATZ",
                max: 2,
            });
        }
        w.alnum("ZEICHENSATZ", &self.charset, 2)?;
        w.raw("00"); // KOMPRIMIERUNG: none
        w.raw(match self.encryption {
            EncryptionMode::None => "0000",
            EncryptionMode::Pkcs7 => "0303",
        });
        // Part 2: tape processing, constants for remote transmission.
        w.raw("   "); // SATZFORMAT
        w.raw("00000"); // SATZLAENGE
        w.raw("00000000"); // BLOCKLAENGE
        // Part 3: KKS fields, not filled by the sender.
        w.raw(" "); // Status
        w.raw("00"); // Wiederholung
        w.raw("5"); // Uebertragungsweg: other
        w.raw("0000000000"); // Verzoegerter Versand
        w.raw("000000"); // Info- und Fehlerfelder
        w.alnum("Variables Infofeld", "", 28)?;
        // Part 4: sender e-mail (positions 275-344) and file description (345-348).
        let email = self.sender_email.as_deref().unwrap_or_default();
        if email.chars().count() > 70 {
            return Err(AuftragError::FieldTooLong {
                field: "E-MAIL-ADRESSE ABSENDER",
                max: 70,
            });
        }
        w.alnum("E-MAIL-ADRESSE ABSENDER", email, 70)?;
        w.alnum("DATEI_BEZEICHNUNG", "", 4)?;

        debug_assert_eq!(w.buf.len(), AUFTRAG_LEN);
        Ok(w.buf)
    }

    /// Decodes an order file, e.g. one returned by an acceptance point.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let bad = |msg: &str| AuftragError::InvalidAuftrag(msg.to_owned());
        if bytes.len() != AUFTRAG_LEN {
            return Err(bad("Länge ist nicht 348 Byte"));
        }
        // 1-based inclusive positions as in the specification.
        let text = |from: usize, to: usize| -> String {
            bytes[from - 1..to]
                .iter()
                .map(|&b| char::from(b))
                .collect::<String>()
        };
        let number = |from: usize, to: usize, field: &str| -> Result<u64> {
            text(from, to)
                .parse()
                .map_err(|_| bad(&format!("{field} ist nicht numerisch")))
        };
        let timestamp = |from: usize, field: &str| -> Result<NaiveDateTime> {
            NaiveDateTime::parse_from_str(&text(from, from + 13), TIMESTAMP_FORMAT)
                .map_err(|_| bad(&format!("{field} ist kein gültiges Datum")))
        };
        let ik = |from: usize| -> Result<Ik> { text(from, from + 14).parse() };

        if text(1, 6) != "500000" || text(7, 8) != "01" {
            return Err(bad("Identifikator oder Version unbekannt"));
        }
        let mode = match text(20, 24).as_str() {
            "ESOL0" => Mode::Echt,
            "TSOL0" => Mode::Test,
            other => {
                return Err(bad(&format!(
                    "Verfahrenskennung {other} wird nicht unterstützt"
                )));
            }
        };
        let transfer_number = u16::try_from(number(25, 27, "TRANSFER_NUMMER")?)
            .ok()
            .and_then(TransferNumber::new)
            .ok_or_else(|| bad("TRANSFER_NUMMER ungültig"))?;
        let encryption = match text(207, 210).as_str() {
            "0000" => EncryptionMode::None,
            "0303" => EncryptionMode::Pkcs7,
            _ => {
                return Err(bad(
                    "Kombination aus Verschlüsselung und Signatur unzulässig",
                ));
            }
        };
        let email = text(275, 344).trim_end().to_owned();
        let to_u32 = |value: u64, field: &str| {
            u32::try_from(value).map_err(|_| bad(&format!("{field} ungültig")))
        };

        Ok(Self {
            mode,
            transfer_number,
            sender_owner: ik(33)?,
            sender_physical: ik(48)?,
            receiver_user: ik(63)?,
            receiver_physical: ik(78)?,
            error_number: to_u32(number(93, 98, "FEHLER_NUMMER")?, "FEHLER_NUMMER")?,
            error_action: to_u32(number(99, 104, "FEHLER_MASSNAHME")?, "FEHLER_MASSNAHME")?,
            logical_file_name: text(105, 115).trim_end().to_owned(),
            created: timestamp(116, "DATUM_ERSTELLUNG")?,
            sent: timestamp(130, "DATUM_UEBERTRAGUNG_GESENDET")?,
            payload_size: number(179, 190, "DATEIGROESSE_NUTZDATEN")?,
            transfer_size: number(191, 202, "DATEIGROESSE_UEBERTRAGUNG")?,
            encryption,
            charset: text(203, 204),
            sender_email: (!email.is_empty()).then_some(email),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Auftragssatz {
        let ts = |s: &str| NaiveDateTime::parse_from_str(s, TIMESTAMP_FORMAT).unwrap();
        Auftragssatz {
            mode: Mode::Echt,
            transfer_number: TransferNumber::new(42).unwrap(),
            sender_owner: "123456789".parse().unwrap(),
            sender_physical: "123456789".parse().unwrap(),
            receiver_user: "109900019".parse().unwrap(),
            receiver_physical: "109900019".parse().unwrap(),
            logical_file_name: "SL345678S11".to_owned(),
            created: ts("20261208143000"),
            sent: ts("20261208143512"),
            payload_size: 3517,
            transfer_size: 6144,
            encryption: EncryptionMode::Pkcs7,
            charset: "I8".to_owned(),
            sender_email: Some("abrechnung@praxis.example".to_owned()),
            error_number: 0,
            error_action: 0,
        }
    }

    #[test]
    fn encodes_fixed_positions() {
        let bytes = sample().to_bytes().unwrap();
        assert_eq!(bytes.len(), AUFTRAG_LEN);
        let at = |from: usize, to: usize| std::str::from_utf8(&bytes[from - 1..to]).unwrap();
        assert_eq!(at(1, 19), "5000000100000348000");
        assert_eq!(at(20, 27), "ESOL0042");
        assert_eq!(at(33, 47), "123456789      ");
        assert_eq!(at(63, 77), "109900019      ");
        assert_eq!(at(93, 104), "000000000000");
        assert_eq!(at(105, 115), "SL345678S11");
        assert_eq!(at(116, 129), "20261208143000");
        assert_eq!(at(130, 143), "20261208143512");
        assert_eq!(at(144, 178), "00000000000000000000000000000000000");
        assert_eq!(at(179, 190), "000000003517");
        assert_eq!(at(191, 202), "000000006144");
        assert_eq!(at(203, 210), "I8000303");
        assert_eq!(at(211, 226), "   0000000000000");
        assert_eq!(at(227, 246), " 0050000000000000000");
        assert_eq!(at(275, 299), "abrechnung@praxis.example");
        assert!(at(300, 348).bytes().all(|b| b == b' '));
    }

    #[test]
    fn roundtrip() {
        let record = sample();
        let parsed = Auftragssatz::parse(&record.to_bytes().unwrap()).unwrap();
        assert_eq!(parsed, record);
    }

    #[test]
    fn rejects_overlong_email() {
        let mut record = sample();
        record.sender_email = Some("a".repeat(71));
        assert!(record.to_bytes().is_err());
    }
}
