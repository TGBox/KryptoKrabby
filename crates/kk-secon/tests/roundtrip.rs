//! Round-trip and profile tests with a throw-away test PKI.

use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Duration;

use cms::content_info::{CmsVersion, ContentInfo};
use cms::enveloped_data::{EnvelopedData, RecipientInfo};
use cms::signed_data::SignedData;
use der::{Decode, Encode};
use kk_secon::algorithms::{ID_AES256_CBC, ID_RSAES_OAEP, ID_RSASSA_PSS};
use kk_secon::{SeconError, Signer, open, seal, verify};
use rsa::PrivateKey;
use rsa::pkcs8::EncodePublicKey;
use sha2::Sha256;
use spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoRef};
use x509_cert::Certificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;

/// Minimal profile without extensions, sufficient for crypto tests.
struct PlainProfile {
    issuer: Name,
    subject: Name,
}

impl BuilderProfile for PlainProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }
    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(Vec::new())
    }
}

struct Party {
    cert: Certificate,
    key: PrivateKey,
}

struct TestPki {
    ca: Party,
    sender: Party,
    receiver: Party,
    stranger: Party,
}

fn new_key() -> PrivateKey {
    // 2048 bit keeps the test suite fast; production keys have 4096 bit.
    PrivateKey::new(&mut rand::rng(), 2048).expect("key generation")
}

fn issue(
    issuer_name: &str,
    issuer_key: &PrivateKey,
    subject: &str,
    key: PrivateKey,
    serial: u32,
) -> Party {
    let mut rng = rand::rng();
    let spki_der = key.to_public_key().to_public_key_der().expect("spki");
    let spki = SubjectPublicKeyInfo::from_der(spki_der.as_bytes()).expect("spki decode");
    let profile = PlainProfile {
        issuer: Name::from_str(issuer_name).expect("issuer"),
        subject: Name::from_str(subject).expect("subject"),
    };
    let builder = CertificateBuilder::new(
        profile,
        SerialNumber::from(serial),
        Validity::from_now(Duration::from_secs(3600)).expect("validity"),
        spki,
    )
    .expect("builder");
    let signer = rsa::pss::SigningKey::<Sha256>::new(issuer_key.clone());
    let cert = builder
        .build_with_rng::<_, rsa::pss::Signature, _>(&signer, &mut rng)
        .expect("certificate");
    Party { cert, key }
}

fn pki() -> &'static TestPki {
    static PKI: OnceLock<TestPki> = OnceLock::new();
    PKI.get_or_init(|| {
        let ca_name = "CN=Test-CA,O=KryptoKrabby Test,C=DE";
        let ca_key = new_key();
        let ca = issue(ca_name, &ca_key, ca_name, ca_key.clone(), 1);
        let sender = issue(
            ca_name,
            &ca.key,
            "CN=Praxis,OU=IK123456789,O=Test,C=DE",
            new_key(),
            2,
        );
        let receiver = issue(
            ca_name,
            &ca.key,
            "CN=DAV,OU=IK109900019,O=Test,C=DE",
            new_key(),
            3,
        );
        let stranger = issue(
            ca_name,
            &ca.key,
            "CN=Fremd,OU=IK999999999,O=Test,C=DE",
            new_key(),
            4,
        );
        TestPki {
            ca,
            sender,
            receiver,
            stranger,
        }
    })
}

fn signer(pki: &TestPki) -> Signer<'_> {
    Signer {
        certificate: &pki.sender.cert,
        chain: std::slice::from_ref(&pki.ca.cert),
        key: &pki.sender.key,
    }
}

const PAYLOAD: &[u8] = b"UNB+UNOC:3+123456789+109900019+261208:1200+00001++SL3456S12'";

#[test]
fn seal_and_open_roundtrip() {
    let pki = pki();
    let sealed = seal(
        PAYLOAD,
        &signer(pki),
        std::slice::from_ref(&pki.receiver.cert),
    )
    .expect("seal");

    let opened = open(&sealed, &pki.receiver.cert, &pki.receiver.key).expect("open");
    assert_eq!(opened.content, PAYLOAD);
    assert_eq!(opened.signer, pki.sender.cert);
}

#[test]
fn foreign_key_cannot_open() {
    let pki = pki();
    let sealed = seal(
        PAYLOAD,
        &signer(pki),
        std::slice::from_ref(&pki.receiver.cert),
    )
    .expect("seal");

    let err = open(&sealed, &pki.stranger.cert, &pki.stranger.key).unwrap_err();
    assert!(matches!(err, SeconError::NotARecipient), "{err:?}");
}

#[test]
fn tampered_content_fails_verification() {
    let pki = pki();
    let signed = kk_secon::sign(PAYLOAD, &signer(pki)).expect("sign");

    let mut content_info = ContentInfo::from_der(&signed).expect("decode");
    let mut signed_data: SignedData = content_info.content.decode_as().expect("signed data");
    let forged = der::asn1::OctetString::new(&b"manipuliert"[..]).expect("octets");
    signed_data.encap_content_info.econtent = Some(der::Any::encode_from(&forged).expect("any"));
    content_info.content = der::Any::encode_from(&signed_data).expect("any");

    let err = verify(&content_info.to_der().expect("encode")).unwrap_err();
    assert!(matches!(err, SeconError::InvalidSignature), "{err:?}");
}

#[test]
fn message_follows_anlage_16_profile() {
    let pki = pki();
    let sealed = seal(
        PAYLOAD,
        &signer(pki),
        &[pki.receiver.cert.clone(), pki.sender.cert.clone()],
    )
    .expect("seal");

    let outer = ContentInfo::from_der(&sealed).expect("outer");
    let enveloped: EnvelopedData = outer.content.decode_as().expect("enveloped");
    assert_eq!(enveloped.version, CmsVersion::V0);
    assert!(enveloped.originator_info.is_none());
    assert!(enveloped.unprotected_attrs.is_none());
    assert_eq!(enveloped.recip_infos.0.len(), 2);
    for info in enveloped.recip_infos.0.iter() {
        let RecipientInfo::Ktri(ktri) = info else {
            panic!("only KeyTransRecipientInfo is allowed");
        };
        assert_eq!(ktri.version, CmsVersion::V0);
        assert_eq!(ktri.key_enc_alg.oid, ID_RSAES_OAEP);
    }
    assert_eq!(
        enveloped.encrypted_content.content_enc_alg.oid,
        ID_AES256_CBC
    );

    let signed = kk_secon::decrypt(&sealed, &pki.sender.cert, &pki.sender.key).expect("decrypt");
    let inner = ContentInfo::from_der(&signed).expect("inner");
    let signed_data: SignedData = inner.content.decode_as().expect("signed data");
    assert_eq!(signed_data.version, CmsVersion::V1);
    assert!(signed_data.crls.is_none());
    let signer_info = signed_data
        .signer_infos
        .0
        .iter()
        .next()
        .expect("signer info");
    assert_eq!(signer_info.version, CmsVersion::V1);
    assert_eq!(signer_info.signature_algorithm.oid, ID_RSASSA_PSS);
    assert!(signer_info.unsigned_attrs.is_none());

    // RSASSA-PSS-params: [0] sha256, [1] mgf1(sha256), [2] saltLength 32, no trailerField.
    // Byte-identical to the parameters in the ITSG trust center certificates.
    let params = signer_info
        .signature_algorithm
        .parameters
        .as_ref()
        .expect("pss params")
        .to_der()
        .expect("encode params");
    assert_eq!(
        params,
        [
            0x30, 0x30, 0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x01, 0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
            0x0d, 0x01, 0x01, 0x08, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x01, 0xa2, 0x03, 0x02, 0x01, 0x20,
        ]
    );
}

/// Writes a sealed sample plus the receiver's key and certificates for a manual
/// interoperability check with OpenSSL (`openssl cms -decrypt` / `-verify`).
/// Run with `KK_EXPORT_DIR=<dir> cargo test -- --ignored export_for_openssl`.
#[test]
#[ignore = "manual interoperability check"]
fn export_for_openssl() {
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use x509_cert::der::EncodePem;

    let dir = std::path::PathBuf::from(std::env::var("KK_EXPORT_DIR").expect("KK_EXPORT_DIR"));
    let pki = pki();
    let sealed = seal(
        PAYLOAD,
        &signer(pki),
        std::slice::from_ref(&pki.receiver.cert),
    )
    .expect("seal");
    std::fs::write(dir.join("sealed.der"), sealed).expect("write");
    std::fs::write(dir.join("payload.txt"), PAYLOAD).expect("write");
    let key = pki.receiver.key.to_pkcs8_pem(LineEnding::LF).expect("pem");
    std::fs::write(dir.join("receiver.key"), key.as_bytes()).expect("write");
    for (name, cert) in [
        ("receiver.pem", &pki.receiver.cert),
        ("ca.pem", &pki.ca.cert),
    ] {
        std::fs::write(dir.join(name), cert.to_pem(LineEnding::LF).expect("pem")).expect("write");
    }
}
