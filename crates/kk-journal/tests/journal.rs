use chrono::NaiveDateTime;
use kk_auftrag::{Auftragssatz, EncryptionMode, Ik, Mode, TransferNumber};
use kk_journal::{Journal, NewTransmission, Status};
use kk_transport::parse_reply;

fn ts(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y%m%d%H%M%S").expect("timestamp")
}

fn ik(s: &str) -> Ik {
    s.parse().expect("ik")
}

fn auftrag(number: TransferNumber) -> Auftragssatz {
    Auftragssatz {
        mode: Mode::Echt,
        transfer_number: number,
        sender_owner: ik("123456789"),
        sender_physical: ik("123456789"),
        receiver_user: ik("107436557"),
        receiver_physical: ik("107436557"),
        logical_file_name: "SL345678S12".to_owned(),
        created: ts("20261208143000"),
        sent: ts("20261208143512"),
        payload_size: 5,
        transfer_size: 4096,
        encryption: EncryptionMode::Pkcs7,
        charset: "I8".to_owned(),
        sender_email: None,
        error_number: 0,
        error_action: 0,
    }
}

fn record(journal: &Journal, started: &str) -> i64 {
    let number = journal
        .next_transfer_number(ik("123456789"), ik("107436557"))
        .expect("number");
    journal
        .record(&NewTransmission {
            auftrag: &auftrag(number),
            source: r"C:\Abrechnung\SL345678S12",
            recipient_email: "inbox@tp5.arz-emmendingen.de",
            payload: b"UNA:+",
            started: ts(started),
        })
        .expect("record")
}

fn reply(subject: &str) -> Vec<u8> {
    format!(
        "From: inbox@tp5.arz-emmendingen.de\r\nSubject: {subject}\r\n\r\n\
         Die Dateien werden unter dem Kennzeichen K-99 gefuehrt.\r\n"
    )
    .into_bytes()
}

#[test]
fn transfer_number_advances_only_after_success() {
    let mut journal = Journal::open_in_memory().expect("open");
    let first = record(&journal, "20261208143500");
    assert_eq!(journal.get(first).expect("get").transfer_number.value(), 1);

    journal
        .mark_failed(first, ts("20261208143510"), "SMTP error: timeout")
        .expect("failed");
    let retry = record(&journal, "20261208150000");
    assert_eq!(journal.get(retry).expect("get").transfer_number.value(), 1);

    journal
        .mark_sent(retry, ts("20261208150005"))
        .expect("sent");
    let next = journal
        .next_transfer_number(ik("123456789"), ik("107436557"))
        .expect("next");
    assert_eq!(next.value(), 2);

    let entry = journal.get(retry).expect("get");
    assert_eq!(entry.status, Status::Sent);
    assert_eq!(entry.physical_name, "ESOL0001");
    assert!(entry.has_copy);
}

#[test]
fn counter_wraps_and_can_be_set() {
    let mut journal = Journal::open_in_memory().expect("open");
    journal
        .set_next_transfer_number(
            ik("123456789"),
            ik("107436557"),
            TransferNumber::new(999).expect("999"),
        )
        .expect("set");
    let id = record(&journal, "20261208143500");
    journal.mark_sent(id, ts("20261208143505")).expect("sent");
    let next = journal
        .next_transfer_number(ik("123456789"), ik("107436557"))
        .expect("next");
    assert_eq!(next.value(), 0);
}

#[test]
fn replies_update_status() {
    let mut journal = Journal::open_in_memory().expect("open");
    let id = record(&journal, "20261208143500");
    journal.mark_sent(id, ts("20261208143505")).expect("sent");

    let raw =
        reply("Annahmebestaetigung ESOL0 Absender: 123456789 Empfaenger: 107436557 Datei Nr.: 001");
    let parsed = parse_reply(&raw).expect("reply");
    let matched = journal
        .record_reply(&parsed, &raw, ts("20261208144000"))
        .expect("store");
    assert_eq!(matched, Some(id));
    let entry = journal.get(id).expect("get");
    assert_eq!(entry.status, Status::Accepted);
    assert_eq!(entry.reference.as_deref(), Some("K-99"));

    let raw =
        reply("Datensatzabweisung ESOL0 Absender: 123456789 Empfaenger: 107436557 Datei Nr.: 001");
    let parsed = parse_reply(&raw).expect("reply");
    journal
        .record_reply(&parsed, &raw, ts("20261209090000"))
        .expect("store");
    assert_eq!(
        journal.get(id).expect("get").status,
        Status::RecordsRejected
    );

    let raw =
        reply("Annahmebestaetigung TSOL0 Absender: 123456789 Empfaenger: 107436557 Datei Nr.: 001");
    let parsed = parse_reply(&raw).expect("reply");
    let other = journal
        .record_reply(&parsed, &raw, ts("20261209090000"))
        .expect("store");
    assert_eq!(other, None, "test reply must not match a real transmission");
}

#[test]
fn purge_keeps_unpaid_copies() {
    let journal = Journal::open_in_memory().expect("open");
    let old_paid = record(&journal, "20241101100000");
    let old_unpaid = record(&journal, "20241102100000");
    let recent = record(&journal, "20261201100000");
    journal
        .mark_paid(old_paid, ts("20241201100000"))
        .expect("paid");
    assert_eq!(journal.payload_copy(old_paid).expect("copy"), None);

    let deleted = journal.purge(ts("20241208000000")).expect("purge");
    assert_eq!(deleted, 1);
    assert!(journal.get(old_paid).is_err());
    assert!(journal.get(old_unpaid).is_ok());
    assert_eq!(
        journal.payload_copy(recent).expect("copy").as_deref(),
        Some(&b"UNA:+"[..])
    );
    assert_eq!(journal.list(10).expect("list").len(), 2);
}
