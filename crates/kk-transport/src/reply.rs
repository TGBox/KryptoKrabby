use kk_auftrag::{Ik, TransferNumber};
use mail_parser::MessageParser;

/// Processing result announced in the subject of a reply (GGT Anlage 7, 3.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyKind {
    /// "Annahmebestaetigung": the delivery is processed further.
    Acceptance,
    /// "Dateiablehnung": the delivery cannot be processed.
    FileRejection,
    /// "Datensatzabweisung": records were rejected during processing.
    RecordRejection,
}

/// Machine readable part of a reply subject, e.g.
/// `Annahmebestaetigung ESOL0 Absender: 123456789 Empfaenger: 987654321 Datei Nr.: 042`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplySubject {
    pub kind: ReplyKind,
    /// Procedure code (Verfahrenskennung), e.g. `ESOL0`.
    pub procedure: Option<String>,
    /// IK of the original sender (order file positions 33-47).
    pub sender: Option<Ik>,
    /// IK of the acceptance point.
    pub receiver: Option<Ik>,
    /// Transfer number of the original file.
    pub transfer_number: Option<TransferNumber>,
}

/// A reply mail of an acceptance point.
#[derive(Debug, Clone)]
pub struct Reply {
    pub subject: String,
    pub from: Option<String>,
    /// Date header as written by the server (RFC 3339).
    pub date: Option<String>,
    /// Parsed subject; `None` if the mail is no recognisable reply.
    pub parsed: Option<ReplySubject>,
    /// Reference under which the acceptance point keeps the delivery.
    pub reference: Option<String>,
    pub body: String,
}

const KINDS: [(&str, ReplyKind); 5] = [
    ("annahmebestaetigung", ReplyKind::Acceptance),
    ("annahmebestätigung", ReplyKind::Acceptance),
    ("dateiablehnung", ReplyKind::FileRejection),
    ("datensatzabweisung", ReplyKind::RecordRejection),
    ("datensatzabweisungen", ReplyKind::RecordRejection),
];

/// Returns the first whitespace separated token following `label`
/// (matched case-insensitively for ASCII letters).
fn token_after<'a>(text: &'a str, lower: &str, label: &str) -> Option<&'a str> {
    let start = lower.find(label)? + label.len();
    text[start..].split_whitespace().next()
}

fn digits(token: Option<&str>) -> Option<&str> {
    let token = token?.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    (!token.is_empty() && token.bytes().all(|b| b.is_ascii_digit())).then_some(token)
}

/// Parses the subject of a reply mail. Returns `None` if it carries no known
/// processing keyword. Prefixes like "AW:" and folded whitespace are tolerated.
pub fn parse_subject(subject: &str) -> Option<ReplySubject> {
    let text = subject.split_whitespace().collect::<Vec<_>>().join(" ");
    // ASCII lowercasing keeps byte offsets identical to `text`.
    let lower = text.to_ascii_lowercase();

    let (pos, keyword, kind) = KINDS
        .iter()
        .filter_map(|(k, kind)| lower.find(k).map(|p| (p, *k, *kind)))
        .min_by_key(|(p, k, _)| (*p, usize::MAX - k.len()))?;

    let procedure = text[pos + keyword.len()..]
        .split_whitespace()
        .next()
        .filter(|t| t.len() == 5 && t.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(str::to_owned);

    let sender = digits(token_after(&text, &lower, "absender:")).and_then(|t| t.parse().ok());
    let receiver = digits(
        token_after(&text, &lower, "empfaenger:")
            .or_else(|| token_after(&text, &lower, "empfänger:")),
    )
    .and_then(|t| t.parse().ok());
    let transfer_number = digits(
        token_after(&text, &lower, "datei nr.:")
            .or_else(|| token_after(&text, &lower, "datei nr:")),
    )
    .and_then(|t| t.parse().ok())
    .and_then(TransferNumber::new);

    Some(ReplySubject {
        kind,
        procedure,
        sender,
        receiver,
        transfer_number,
    })
}

/// Extracts the reference from "... unter dem Kennzeichen <X> geführt".
fn reference(body: &str) -> Option<String> {
    let text = body.split_whitespace().collect::<Vec<_>>().join(" ");
    let lower = text.to_ascii_lowercase();
    let token = token_after(&text, &lower, "unter dem kennzeichen")?;
    let token = token.trim_matches(|c: char| matches!(c, '<' | '>' | '"' | '„' | '“' | ',' | '.'));
    (!token.is_empty()).then(|| token.to_owned())
}

/// Parses a raw RFC 5322 message into a [`Reply`].
pub fn parse_reply(raw: &[u8]) -> Option<Reply> {
    let message = MessageParser::default().parse(raw)?;
    let subject = message.subject().unwrap_or_default().to_owned();
    let body = message
        .body_text(0)
        .map(|b| b.into_owned())
        .unwrap_or_default();
    let from = message
        .from()
        .and_then(|a| a.first())
        .and_then(|a| a.address())
        .map(str::to_owned);
    Some(Reply {
        parsed: parse_subject(&subject),
        reference: reference(&body),
        date: message.date().map(|d| d.to_rfc3339()),
        subject,
        from,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acceptance_subject() {
        let s = parse_subject(
            "Annahmebestaetigung ESOL0 Absender: 123456789 Empfaenger: 107436557 Datei Nr.: 042",
        )
        .expect("recognised");
        assert_eq!(s.kind, ReplyKind::Acceptance);
        assert_eq!(s.procedure.as_deref(), Some("ESOL0"));
        assert_eq!(
            s.sender.map(|i| i.to_string()).as_deref(),
            Some("123456789")
        );
        assert_eq!(
            s.receiver.map(|i| i.to_string()).as_deref(),
            Some("107436557")
        );
        assert_eq!(s.transfer_number.map(|t| t.value()), Some(42));
    }

    #[test]
    fn folded_rejection_subject() {
        let s = parse_subject(
            "AW: Dateiablehnung TSOL0 Absender: 123456789 Empfaenger:\r\n 107436557 Datei\r\n Nr.: 7",
        )
        .expect("recognised");
        assert_eq!(s.kind, ReplyKind::FileRejection);
        assert_eq!(s.procedure.as_deref(), Some("TSOL0"));
        assert_eq!(s.transfer_number.map(|t| t.value()), Some(7));
    }

    #[test]
    fn record_rejection_without_procedure() {
        let s = parse_subject(
            "Datensatzabweisung Absender: 123456789 Empfaenger: 107436557 Datei Nr.: 321",
        )
        .expect("recognised");
        assert_eq!(s.kind, ReplyKind::RecordRejection);
        assert_eq!(s.procedure, None);
        assert_eq!(s.transfer_number.map(|t| t.value()), Some(321));
    }

    #[test]
    fn unrelated_subject() {
        assert_eq!(parse_subject("Newsletter Dezember"), None);
    }

    #[test]
    fn full_reply() {
        let raw = b"From: Datenannahme <inbox@tp5.arz-emmendingen.de>\r\n\
To: praxis@example.de\r\n\
Date: Tue, 8 Dec 2026 14:31:00 +0100\r\n\
Subject: Annahmebestaetigung ESOL0 Absender: 123456789 Empfaenger: 107436557 Datei Nr.: 012\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Die vorstehenden Dateien werden in unserer Organisation unter dem Kennzeichen\r\n\
A-2026-4711 gef\xc3\xbchrt.\r\n";
        let reply = parse_reply(raw).expect("parsed");
        assert_eq!(reply.from.as_deref(), Some("inbox@tp5.arz-emmendingen.de"));
        assert_eq!(reply.reference.as_deref(), Some("A-2026-4711"));
        assert_eq!(
            reply
                .parsed
                .and_then(|p| p.transfer_number)
                .map(|t| t.value()),
            Some(12)
        );
    }
}
