//! Data model of one KOTR message (one institution).

use chrono::NaiveDate;
use kk_auftrag::Ik;

use crate::edifact::Segment;
use crate::{KtrError, Result};

/// Kind of a VKG link ("Art der Verknüpfung").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// 01: from the IK on the insurance card to the cost carrier.
    CostCarrier,
    /// 02: acceptance point without decryption authority.
    AcceptancePoint,
    /// 03: acceptance point with decryption authority.
    DecryptingAcceptancePoint,
    /// 09: acceptance point for paper documents.
    PaperAcceptancePoint,
    /// Any other key.
    Other(u8),
}

impl LinkKind {
    fn from_code(code: &str) -> Self {
        match code {
            "01" => Self::CostCarrier,
            "02" => Self::AcceptancePoint,
            "03" => Self::DecryptingAcceptancePoint,
            "09" => Self::PaperAcceptancePoint,
            other => Self::Other(other.parse().unwrap_or(0)),
        }
    }
}

/// VKG segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Art der Verknüpfung.
    pub kind: LinkKind,
    /// IK des Verknüpfungspartners.
    pub target: Ik,
    /// Leistungserbringergruppe (`5` = Sonstige Leistungserbringer).
    pub provider_group: String,
    /// IK der Abrechnungsstelle the link is limited to (empty: valid for all).
    pub billing_office: String,
    /// Art der Datenlieferung (`07` digital billing, `30` fully electronic, ...).
    pub delivery: String,
    /// Übermittlungsmedium.
    pub medium: String,
    /// Standort des Leistungserbringers nach Bundesland.
    pub state: String,
    /// Standort nach KV-Bezirk.
    pub kv_district: String,
    /// Abrechnungscode (`00` collective key for all services).
    pub billing_code: String,
    /// Tarifkennzeichen.
    pub tariff: String,
    /// Unterverfahren.
    pub sub_procedure: String,
}

/// One DFU segment: a remote transmission channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DfuChannel {
    /// Laufende Nummer (priority within the UEM).
    pub sequence: u8,
    /// DFÜ protocol key (`070` e-mail, `016` FTAM, `080` KIM).
    pub protocol: String,
    /// Kommunikationskanal: address, e.g. the e-mail address.
    pub address: String,
}

/// UEM segment with its DFU channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmission {
    /// Art des Übermittlungsmediums (`1` = DFÜ).
    pub medium: String,
    /// Zeichensatz expected by the receiver (e.g. `I8`).
    pub charset: String,
    /// Channels in the order of the file.
    pub channels: Vec<DfuChannel>,
}

/// ANS segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// Art der Anschrift (1 house address, 2 post box, ...).
    pub kind: String,
    /// Postleitzahl.
    pub postcode: String,
    /// Ort.
    pub city: String,
    /// Straße und Hausnummer oder Postfach.
    pub street: String,
}

/// An institution of a cost carrier file (one KOTR message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Institution {
    /// Institutionskennzeichen.
    pub ik: Ik,
    /// Kurzbezeichnung.
    pub short_name: String,
    /// Name lines of the NAM segment.
    pub name: Vec<String>,
    /// Gültigkeitsdatum ab.
    pub valid_from: Option<NaiveDate>,
    /// Gültigkeitsdatum bis.
    pub valid_to: Option<NaiveDate>,
    /// Verarbeitungskennzeichen (`03` = cancelled).
    pub processing: String,
    /// VKG links.
    pub links: Vec<Link>,
    /// Addresses.
    pub addresses: Vec<Address>,
    /// Transmission media.
    pub transmissions: Vec<Transmission>,
}

fn date(value: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(value, "%Y%m%d").ok()
}

impl Institution {
    /// Full name as one line.
    pub fn display_name(&self) -> String {
        if self.name.is_empty() {
            self.short_name.clone()
        } else {
            self.name.join(" ")
        }
    }

    /// Whether the entry is valid on `day` and not cancelled.
    pub fn is_valid_on(&self, day: NaiveDate) -> bool {
        self.processing != "03"
            && self.valid_from.is_none_or(|from| from <= day)
            && self.valid_to.is_none_or(|to| day <= to)
    }

    /// E-mail address for remote transmission (UEM medium 1, DFU protocol 070),
    /// together with the character set of that UEM.
    pub fn email_channel(&self) -> Option<(&str, &str)> {
        self.transmissions
            .iter()
            .filter(|t| t.medium == "1")
            .flat_map(|t| {
                t.channels
                    .iter()
                    .filter(|c| c.protocol == "070" && c.address.contains('@'))
                    .map(move |c| (c.sequence, c.address.as_str(), t.charset.as_str()))
            })
            .min_by_key(|(sequence, _, _)| *sequence)
            .map(|(_, address, charset)| (address, charset))
    }

    /// Builds an institution from the segments between UNH and UNT.
    pub(crate) fn from_segments(segments: &[Segment]) -> Result<Self> {
        let idk = segments
            .iter()
            .find(|s| s.tag == "IDK")
            .ok_or_else(|| KtrError::InvalidFile("Nachricht ohne IDK-Segment".to_owned()))?;
        let ik: Ik = idk
            .get(1)
            .parse()
            .map_err(|_| KtrError::InvalidFile(format!("ungültiges IK {}", idk.get(1))))?;

        let mut institution = Self {
            ik,
            short_name: idk.get(3).to_owned(),
            name: Vec::new(),
            valid_from: None,
            valid_to: None,
            processing: String::new(),
            links: Vec::new(),
            addresses: Vec::new(),
            transmissions: Vec::new(),
        };

        let mut seen_vdt = false;
        for seg in segments {
            match seg.tag.as_str() {
                // Only the first VDT belongs to the IDK; later ones qualify other segments.
                "VDT" if !seen_vdt => {
                    seen_vdt = true;
                    institution.valid_from = date(seg.get(1));
                    institution.valid_to = date(seg.get(2));
                }
                "FKT" => institution.processing = seg.get(1).to_owned(),
                "VKG" => {
                    if let Ok(target) = seg.get(2).parse() {
                        institution.links.push(Link {
                            kind: LinkKind::from_code(seg.get(1)),
                            target,
                            provider_group: seg.get(3).to_owned(),
                            billing_office: seg.get(4).to_owned(),
                            delivery: seg.get(5).to_owned(),
                            medium: seg.get(6).to_owned(),
                            state: seg.get(7).to_owned(),
                            kv_district: seg.get(8).to_owned(),
                            billing_code: seg.get(9).to_owned(),
                            tariff: seg.get(10).to_owned(),
                            sub_procedure: seg.get(11).to_owned(),
                        });
                    }
                }
                "NAM" => {
                    institution.name = seg
                        .elements
                        .iter()
                        .skip(1)
                        .filter_map(|e| e.first())
                        .filter(|n| !n.is_empty())
                        .cloned()
                        .collect();
                }
                "ANS" => institution.addresses.push(Address {
                    kind: seg.get(1).to_owned(),
                    postcode: seg.get(2).to_owned(),
                    city: seg.get(3).to_owned(),
                    street: seg.get(4).to_owned(),
                }),
                "UEM" => institution.transmissions.push(Transmission {
                    medium: seg.get(1).to_owned(),
                    charset: seg.get(3).to_owned(),
                    channels: Vec::new(),
                }),
                "DFU" => {
                    if let Some(uem) = institution.transmissions.last_mut() {
                        uem.channels.push(DfuChannel {
                            sequence: seg.get(1).parse().unwrap_or(u8::MAX),
                            protocol: seg.get(2).to_owned(),
                            address: seg.get(7).to_owned(),
                        });
                    }
                }
                _ => {}
            }
        }
        Ok(institution)
    }
}
