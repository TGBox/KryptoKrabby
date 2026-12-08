use chrono::NaiveDateTime;
use kk_auftrag::{AUFTRAG_LEN, Auftragssatz, physical_file_name};
use lettre::Message;
use lettre::message::header::ContentType;
use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart};

use crate::{Result, TransportError};

/// Contact details of the sender, written into the mail body (GGT Anlage 7, 3.2.1).
#[derive(Debug, Clone, Default)]
pub struct SenderContact {
    pub company: String,
    pub contact_person: String,
    pub email: String,
    pub phone: String,
    pub fax: String,
}

/// One billing file ready to be mailed to an acceptance point.
#[derive(Debug, Clone, Copy)]
pub struct Submission<'a> {
    /// Address of the sending mailbox.
    pub from: &'a str,
    /// E-mail address of the acceptance point (from the cost carrier file).
    pub to: &'a str,
    /// Order record describing the payload.
    pub auftrag: &'a Auftragssatz,
    /// The signed and encrypted payload as it is transmitted.
    pub payload: &'a [u8],
    /// Contact details for the mail body.
    pub contact: &'a SenderContact,
}

fn mailbox(name: Option<String>, address: &str) -> Result<Mailbox> {
    let address = address
        .trim()
        .parse()
        .map_err(|e: lettre::address::AddressError| TransportError::Address {
            address: address.to_owned(),
            reason: e.to_string(),
        })?;
    Ok(Mailbox::new(name, address))
}

fn timestamp(at: NaiveDateTime) -> String {
    at.format("%Y%m%d:%H%M%S").to_string()
}

/// Builds the body text: sender IK, file list and contact details.
fn body(submission: &Submission<'_>, auftrag_name: &str, payload_name: &str) -> String {
    let auftrag = submission.auftrag;
    let created = timestamp(auftrag.created);
    let contact = submission.contact;
    let lines = [
        auftrag.sender_owner.as_str().to_owned(),
        format!("{auftrag_name}, {AUFTRAG_LEN}, {created}"),
        format!("{payload_name}, {}, {created}", submission.payload.len()),
        contact.company.clone(),
        contact.contact_person.clone(),
        contact.email.clone(),
        contact.phone.clone(),
        contact.fax.clone(),
    ];
    let mut text = lines.join("\r\n");
    text.push_str("\r\n");
    text
}

/// Builds the submission mail of GGT Anlage 7: subject is the sender IK,
/// exactly two attachments (order file first, then the payload).
pub fn build_message(submission: &Submission<'_>) -> Result<Message> {
    let auftrag = submission.auftrag;
    let transfer_size = usize::try_from(auftrag.transfer_size).ok();
    if transfer_size != Some(submission.payload.len()) {
        return Err(TransportError::Inconsistent(format!(
            "order file states {} bytes, payload has {} bytes",
            auftrag.transfer_size,
            submission.payload.len()
        )));
    }

    let payload_name = physical_file_name(auftrag.mode, auftrag.transfer_number);
    let auftrag_name = format!("{payload_name}.AUF");
    let auftrag_bytes = auftrag.to_bytes()?;
    let sender_ik = auftrag.sender_owner.as_str().to_owned();
    let octets = ContentType::parse("application/octet-stream")
        .map_err(|e| TransportError::Message(e.to_string()))?;

    let parts = MultiPart::mixed()
        .singlepart(SinglePart::plain(body(
            submission,
            &auftrag_name,
            &payload_name,
        )))
        .singlepart(Attachment::new(auftrag_name).body(auftrag_bytes, octets.clone()))
        .singlepart(Attachment::new(payload_name).body(submission.payload.to_vec(), octets));

    Message::builder()
        .from(mailbox(Some(sender_ik.clone()), submission.from)?)
        .to(mailbox(None, submission.to)?)
        .subject(sender_ik)
        .multipart(parts)
        .map_err(|e| TransportError::Message(e.to_string()))
}

/// Address of the ITSG trust center accepting certification requests (GGT Anlage 7, 3.1).
pub const ITSG_REQUEST_ADDRESS: &str = "itsg-crq@cci.de";

/// Builds the mail carrying a PKCS#10 certification request to the ITSG trust center.
pub fn build_certificate_request(
    from: &str,
    ik: &str,
    file_name: &str,
    request: &[u8],
) -> Result<Message> {
    let octets = ContentType::parse("application/octet-stream")
        .map_err(|e| TransportError::Message(e.to_string()))?;
    let parts = MultiPart::mixed()
        .singlepart(SinglePart::plain(format!("{ik}\r\n")))
        .singlepart(Attachment::new(file_name.to_owned()).body(request.to_vec(), octets));
    Message::builder()
        .from(mailbox(Some(ik.to_owned()), from)?)
        .to(mailbox(None, ITSG_REQUEST_ADDRESS)?)
        .subject(format!("Zertifizierungsanfrage fuer {ik}"))
        .multipart(parts)
        .map_err(|e| TransportError::Message(e.to_string()))
}
