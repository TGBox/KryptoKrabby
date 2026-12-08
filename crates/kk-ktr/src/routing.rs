//! Lookup of acceptance points across all loaded cost carrier files.

use chrono::NaiveDate;
use kk_auftrag::Ik;

use crate::edifact::{Segment, segments};
use crate::model::{Institution, LinkKind};
use crate::{KtrError, Result};

/// Where and how to send a payload file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// Acceptance point with decryption authority (EMPFAENGER_NUTZER, encryption key).
    pub decrypting: Institution,
    /// Physical receiver (EMPFAENGER_PHYSIKALISCH), may be a network operator.
    pub physical: Institution,
    /// E-mail address of the physical receiver.
    pub email: String,
    /// Character set declared by the receiver for the order file.
    pub charset: String,
}

/// All institutions of the loaded cost carrier files.
#[derive(Debug, Clone, Default)]
pub struct CostCarrierDirectory {
    institutions: Vec<Institution>,
}

fn is_billing_delivery(delivery: &str) -> bool {
    matches!(delivery, "07" | "30")
}

impl CostCarrierDirectory {
    /// Creates an empty directory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the institutions of one cost carrier file (e.g. `AO05Q426.ke3`).
    ///
    /// Returns the number of institutions read.
    pub fn load(&mut self, data: &[u8]) -> Result<usize> {
        let segs = segments(data);
        if segs.first().map(|s| s.tag.as_str()) != Some("UNB") {
            return Err(KtrError::InvalidFile("UNB-Segment fehlt".to_owned()));
        }
        let mut count = 0;
        let mut message: Vec<Segment> = Vec::new();
        let mut in_message = false;
        for seg in segs {
            match seg.tag.as_str() {
                "UNH" => {
                    if seg.component(2, 0) != "KOTR" {
                        return Err(KtrError::InvalidFile(format!(
                            "unerwarteter Nachrichtentyp {}",
                            seg.component(2, 0)
                        )));
                    }
                    in_message = true;
                    message.clear();
                }
                "UNT" => {
                    if in_message {
                        self.institutions
                            .push(Institution::from_segments(&message)?);
                        count += 1;
                    }
                    in_message = false;
                }
                _ if in_message => message.push(seg),
                _ => {}
            }
        }
        if count == 0 {
            return Err(KtrError::InvalidFile(
                "keine Institutionen enthalten".to_owned(),
            ));
        }
        Ok(count)
    }

    /// Number of loaded institution entries.
    pub fn len(&self) -> usize {
        self.institutions.len()
    }

    /// Whether no file has been loaded.
    pub fn is_empty(&self) -> bool {
        self.institutions.is_empty()
    }

    /// The entry for `ik` valid on `day`; the newest one if several are valid.
    pub fn find(&self, ik: &Ik, day: NaiveDate) -> Option<&Institution> {
        self.institutions
            .iter()
            .filter(|i| &i.ik == ik && i.is_valid_on(day))
            .max_by_key(|i| i.valid_from)
    }

    fn require(&self, ik: &Ik, day: NaiveDate) -> Result<&Institution> {
        self.find(ik, day)
            .ok_or_else(|| KtrError::UnknownIk(ik.to_string()))
    }

    /// Route for a payload whose UNB receiver is the acceptance point `decrypting_ik`.
    pub fn route(&self, decrypting_ik: &Ik, day: NaiveDate) -> Result<Route> {
        let decrypting = self.require(decrypting_ik, day)?;

        // An acceptance point with decryption authority may delegate the physical
        // reception to a network operator (link type 02).
        let physical = decrypting
            .links
            .iter()
            .filter(|l| l.kind == LinkKind::AcceptancePoint)
            .filter(|l| l.delivery.is_empty() || is_billing_delivery(&l.delivery))
            .find_map(|l| self.find(&l.target, day))
            .unwrap_or(decrypting);

        let (email, charset) = physical
            .email_channel()
            .ok_or_else(|| KtrError::NoEmailAddress(physical.ik.to_string()))?;

        Ok(Route {
            decrypting: decrypting.clone(),
            physical: physical.clone(),
            email: email.to_owned(),
            charset: if charset.is_empty() { "I8" } else { charset }.to_owned(),
        })
    }

    /// The acceptance point with decryption authority responsible for billing of the
    /// health insurance `carrier_ik` (IK from the prescription or insurance card).
    ///
    /// `billing_code` is the provider's Abrechnungscode, `state` the two digit
    /// Bundesland key of the practice location. Specific entries win over the
    /// collective key `00` and the special key `99`.
    pub fn decrypting_point_for(
        &self,
        carrier_ik: &Ik,
        billing_code: &str,
        state: &str,
        day: NaiveDate,
    ) -> Result<Ik> {
        let mut carrier = self.require(carrier_ik, day)?;
        if let Some(link) = carrier
            .links
            .iter()
            .find(|l| l.kind == LinkKind::CostCarrier && &l.target != carrier_ik)
        {
            carrier = self.require(&link.target, day)?;
        }

        let rank = |code: &str| match code {
            c if c == billing_code => Some(0),
            "00" => Some(1),
            "99" => Some(2),
            _ => None,
        };
        carrier
            .links
            .iter()
            .filter(|l| l.kind == LinkKind::DecryptingAcceptancePoint)
            .filter(|l| l.provider_group.is_empty() || l.provider_group == "5")
            .filter(|l| is_billing_delivery(&l.delivery))
            .filter(|l| l.state.is_empty() || l.state == state)
            .filter_map(|l| rank(&l.billing_code).map(|r| (r, l.state.is_empty(), l)))
            .min_by_key(|(r, generic_state, _)| (*r, *generic_state))
            .map(|(_, _, l)| l.target)
            .ok_or_else(|| KtrError::NoAcceptancePoint(carrier.ik.to_string()))
    }
}
