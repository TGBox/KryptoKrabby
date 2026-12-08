use chrono::NaiveDateTime;
use kk_auftrag::{Auftragssatz, EncryptionMode, Mode, TransferNumber};
use kk_transport::{SenderContact, Submission, TransportError, build_message};
use mail_parser::MessageParser;

fn auftrag(transfer_size: u64) -> Auftragssatz {
    let ts = |s: &str| NaiveDateTime::parse_from_str(s, "%Y%m%d%H%M%S").expect("timestamp");
    Auftragssatz {
        mode: Mode::Test,
        transfer_number: TransferNumber::new(7).expect("transfer number"),
        sender_owner: "123456789".parse().expect("ik"),
        sender_physical: "123456789".parse().expect("ik"),
        receiver_user: "107436557".parse().expect("ik"),
        receiver_physical: "107436557".parse().expect("ik"),
        logical_file_name: "SL345678S12".to_owned(),
        created: ts("20261208143000"),
        sent: ts("20261208143512"),
        payload_size: 100,
        transfer_size,
        encryption: EncryptionMode::Pkcs7,
        charset: "I8".to_owned(),
        sender_email: Some("abrechnung@praxis.example".to_owned()),
        error_number: 0,
        error_action: 0,
    }
}

fn contact() -> SenderContact {
    SenderContact {
        company: "Physiotherapie Müller".to_owned(),
        contact_person: "Erika Müller".to_owned(),
        email: "abrechnung@praxis.example".to_owned(),
        phone: "07641 12345".to_owned(),
        fax: String::new(),
    }
}

#[test]
fn mail_follows_anlage_7() {
    let payload: Vec<u8> = (0..=255u8).cycle().take(1234).collect();
    let auftrag = auftrag(payload.len() as u64);
    let contact = contact();
    let message = build_message(&Submission {
        from: "abrechnung@praxis.example",
        to: "inbox@tp5.arz-emmendingen.de",
        auftrag: &auftrag,
        payload: &payload,
        contact: &contact,
    })
    .expect("message");

    let raw = message.formatted();
    let parsed = MessageParser::default().parse(&raw).expect("parse");
    assert_eq!(parsed.subject(), Some("123456789"));
    assert_eq!(
        parsed
            .to()
            .and_then(|a| a.first())
            .and_then(|a| a.address()),
        Some("inbox@tp5.arz-emmendingen.de")
    );

    let attachments: Vec<_> = parsed.attachments().collect();
    assert_eq!(attachments.len(), 2);
    assert_eq!(attachments[0].attachment_name(), Some("TSOL0007.AUF"));
    assert_eq!(
        attachments[0].decoded().as_ref(),
        auftrag.to_bytes().expect("auftrag").as_slice()
    );
    assert_eq!(attachments[1].attachment_name(), Some("TSOL0007"));
    assert_eq!(attachments[1].decoded().as_ref(), payload.as_slice());

    let body = parsed.body_text(0).expect("body");
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines[0], "123456789");
    assert_eq!(lines[1], "TSOL0007.AUF, 348, 20261208:143000");
    assert_eq!(lines[2], "TSOL0007, 1234, 20261208:143000");
    assert_eq!(lines[3], "Physiotherapie Müller");
}

#[test]
fn size_mismatch_is_rejected() {
    let auftrag = auftrag(999);
    let contact = contact();
    let result = build_message(&Submission {
        from: "abrechnung@praxis.example",
        to: "inbox@tp5.arz-emmendingen.de",
        auftrag: &auftrag,
        payload: b"short",
        contact: &contact,
    });
    assert!(matches!(result, Err(TransportError::Inconsistent(_))));
}
