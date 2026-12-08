//! Tests against the real ITSG lists, downloaded on 2026-12-08
//! (`tests/data`, public data of trustcenter-data.itsg.de).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cms::content_info::ContentInfo;
use der::{Decode, Encode};
use kk_pki::identity::{certification_request, decrypt_key, encrypt_key, read_certificates};
use kk_pki::{
    ITSG_ROOT_FINGERPRINTS, PkiError, RequestSubject, TrustStore, ik_of, parse_crl, parse_key_list,
};
use x509_cert::request::CertReq;

const KEY_LIST: &str = include_str!("data/annahme-rsa4096.key");
const CRL: &[u8] = include_bytes!("data/sperrliste-le-rsa4096.crl");

/// 2026-12-08 12:00 UTC, inside the validity of the downloaded CRL.
fn snapshot_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_796_731_200)
}

fn store() -> TrustStore {
    let mut store = TrustStore::new(true);
    store
        .add_certificates(parse_key_list(KEY_LIST).unwrap(), &ITSG_ROOT_FINGERPRINTS)
        .unwrap();
    store.add_crl(parse_crl(CRL).unwrap()).unwrap();
    store
}

#[test]
fn parses_acceptance_list() {
    let certs = parse_key_list(KEY_LIST).unwrap();
    assert_eq!(certs.len(), 65);
    assert_eq!(certs.iter().filter(|c| ik_of(c).is_some()).count(), 60);
}

#[test]
fn validates_acceptance_point_certificates() {
    let store = store();
    let at = snapshot_time();
    let participants: Vec<_> = store
        .certificates()
        .iter()
        .filter(|c| ik_of(c).is_some())
        .collect();
    let valid = participants
        .iter()
        .filter(|c| store.validate(c, at).is_ok())
        .count();
    // Every certificate on the list chains to a pinned root with valid PSS signatures;
    // only expired ones may fail.
    for cert in &participants {
        if let Err(err) = store.validate(cert, at) {
            assert!(matches!(err, PkiError::Expired(_)), "{err}");
        }
    }
    assert!(valid >= 50, "only {valid} valid certificates");

    let cert = store.certificate_for_ik("100395611", at).unwrap();
    assert_eq!(ik_of(&cert).as_deref(), Some("100395611"));
    let chain = store.validate(&cert, at).unwrap();
    assert_eq!(chain.len(), 2, "CA and root");
}

#[test]
fn rejects_without_pinned_root() {
    let mut store = TrustStore::new(false);
    store
        .add_certificates(parse_key_list(KEY_LIST).unwrap(), &[])
        .unwrap();
    let err = store
        .certificate_for_ik("100395611", snapshot_time())
        .unwrap_err();
    assert!(matches!(err, PkiError::NoCertificateForIk(_)), "{err}");
}

#[test]
fn requires_current_crl() {
    let mut store = TrustStore::new(true);
    store
        .add_certificates(parse_key_list(KEY_LIST).unwrap(), &ITSG_ROOT_FINGERPRINTS)
        .unwrap();
    let cert = store
        .certificates()
        .iter()
        .find(|c| ik_of(c).as_deref() == Some("100395611"))
        .unwrap()
        .clone();
    let err = store.validate(&cert, snapshot_time()).unwrap_err();
    assert!(matches!(err, PkiError::MissingCrl(_)), "{err}");
}

#[test]
fn unknown_ik_is_reported() {
    let err = store()
        .certificate_for_ik("999999999", snapshot_time())
        .unwrap_err();
    assert!(matches!(err, PkiError::NoCertificateForIk(_)));
}

#[test]
fn certification_request_and_key_storage() {
    let key = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
    let subject = RequestSubject {
        ik: "123456789".to_owned(),
        organisation: "Physiotherapie Muster, Inh. A. Muster".to_owned(),
        contact: "Anna Muster".to_owned(),
    };
    assert_eq!(subject.request_file_name(), "12345678.p10");

    let der = certification_request(&key, &subject).unwrap();
    let request = CertReq::from_der(&der).unwrap();
    let name = request.info.subject.to_string();
    assert!(name.contains("OU=IK123456789"), "{name}");
    assert!(name.contains("Muster\\, Inh."), "{name}");

    let pem = encrypt_key(&key, "geheim").unwrap();
    assert!(pem.contains("ENCRYPTED PRIVATE KEY"));
    assert_eq!(decrypt_key(&pem, "geheim").unwrap(), key);
    assert!(decrypt_key(&pem, "falsch").is_err());
}

#[test]
fn reads_pkcs7_certificate_reply() {
    let cert = parse_key_list(KEY_LIST).unwrap().remove(3);
    let reply = ContentInfo::try_from(cert.clone())
        .unwrap()
        .to_der()
        .unwrap();
    assert_eq!(read_certificates(&reply).unwrap(), vec![cert.clone()]);
    assert_eq!(
        read_certificates(&cert.to_der().unwrap()).unwrap(),
        vec![cert]
    );
}

/// Writes a sample request for `openssl req -verify`.
/// Run with `KK_EXPORT_DIR=<dir> cargo test -- --ignored export_request`.
#[test]
#[ignore = "manual interoperability check"]
fn export_request() {
    let dir = std::path::PathBuf::from(std::env::var("KK_EXPORT_DIR").expect("KK_EXPORT_DIR"));
    let key = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
    let subject = RequestSubject {
        ik: "123456789".to_owned(),
        organisation: "Physiotherapie Muster".to_owned(),
        contact: "Anna Muster".to_owned(),
    };
    let der = certification_request(&key, &subject).unwrap();
    std::fs::write(dir.join(subject.request_file_name()), der).unwrap();
}
