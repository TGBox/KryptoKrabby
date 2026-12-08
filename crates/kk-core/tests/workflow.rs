//! End-to-end preparation of a payload file with the real ITSG and cost
//! carrier data of 08.12.2026 and a self-signed test identity.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::NaiveDateTime;
use kk_auftrag::Mode;
use kk_core::{CoreError, DataDir, RequestSubject, Secrets, Settings, Workspace};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kk-core-{name}-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean temp dir");
    }
    dir
}

fn copy_dir(from: &Path, to: &Path) {
    for entry in fs::read_dir(from).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_file() && path.file_name().is_some_and(|n| n != ".gitattributes") {
            fs::copy(&path, to.join(path.file_name().expect("name"))).expect("copy");
        }
    }
}

fn workspace(name: &str) -> (Workspace, PathBuf) {
    let root = temp_dir(name);
    let dir = DataDir::at(&root).expect("data dir");
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    copy_dir(&crates.join("kk-pki/tests/data"), &dir.trust_dir());
    copy_dir(&crates.join("kk-ktr/tests/data"), &dir.cost_carrier_dir());
    let mut ws = Workspace::open(dir, Secrets::in_memory()).expect("open");
    ws.save_settings(Settings {
        ik: "123456789".into(),
        company: "Physiotherapie Test".into(),
        email: "abrechnung@praxis.example".into(),
        ..Settings::default()
    })
    .expect("settings");
    (ws, root)
}

fn subject() -> RequestSubject {
    RequestSubject {
        ik: "123456789".into(),
        organisation: "Physiotherapie Test".into(),
        contact: "Erika Test".into(),
    }
}

fn at() -> NaiveDateTime {
    NaiveDateTime::parse_from_str("2026-12-08 13:30:00", "%Y-%m-%d %H:%M:%S").expect("time")
}

#[test]
fn prepares_payload_for_acceptance_point() {
    let (mut ws, root) = workspace("prepare");
    assert!(ws.trust_status().ready, "{}", ws.trust_status().text);
    assert_eq!(ws.cost_carrier_status().0, 8);
    assert!(!ws.identity_status().ready);

    let request = ws
        .create_key("ein langes Testkennwort", &subject())
        .expect("key");
    assert_eq!(
        request.file_name().and_then(|n| n.to_str()),
        Some("12345678.p10")
    );
    ws.create_test_certificate(&subject()).expect("test cert");
    assert!(ws.identity_status().ready, "{}", ws.identity_status().text);

    let payload_file = root.join("SL345678S12");
    fs::write(
        &payload_file,
        b"UNA:+.? 'UNB+UNOC:3+123456789+107436557+20261208:1430+00001+B+SL345678S12+0'UNZ+0+00001'",
    )
    .expect("payload");

    let prepared = ws.prepare_at(&payload_file, at()).expect("prepare");
    assert_eq!(prepared.email, "inbox@tp5.arz-emmendingen.de");
    assert_eq!(prepared.auftrag.mode, Mode::Test);
    assert_eq!(prepared.auftrag.transfer_number.value(), 1);
    assert_eq!(prepared.auftrag.charset, "I8");
    assert_eq!(prepared.auftrag.transfer_size, prepared.sealed.len() as u64);
    assert!(
        prepared.certificate.contains("IK107436557"),
        "{}",
        prepared.certificate
    );

    // Without SMTP password nothing is journaled.
    let err = ws.send(&prepared).expect_err("no password");
    assert!(matches!(err, CoreError::Missing(_)));
    assert!(ws.transmissions(10).expect("list").is_empty());

    fs::remove_dir_all(root).ok();
}

#[test]
fn rejects_foreign_sender() {
    let (mut ws, root) = workspace("foreign");
    ws.create_key("ein langes Testkennwort", &subject())
        .expect("key");
    ws.create_test_certificate(&subject()).expect("test cert");
    let payload_file = root.join("SL999999S12");
    fs::write(
        &payload_file,
        b"UNB+UNOC:3+999999999+107436557+20261208:1430+00001+B+SL999999S12+2'",
    )
    .expect("payload");
    let err = ws.prepare_at(&payload_file, at()).expect_err("foreign");
    assert!(matches!(err, CoreError::Payload(_)), "{err}");
    fs::remove_dir_all(root).ok();
}
