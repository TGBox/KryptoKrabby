//! The own key pair: generation, certification request, certificate import and storage.

use std::str::FromStr;

use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::{Decode, DecodePem, Encode};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::PrivateKey;
use sha2::Sha256;
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::Certificate;
use x509_cert::builder::{Builder, RequestBuilder};
use x509_cert::name::Name;

use crate::{PkiError, Result};

/// RSA key size required by Anlage 16.
pub const KEY_BITS: usize = 4096;

/// Organisation name of the ITSG trust center for "Sonstige Leistungserbringer".
pub const ITSG_ORGANISATION: &str = "ITSG TrustCenter fuer sonstige Leistungserbringer";

/// Generates a new RSA key with 4096 bit.
///
/// This takes a few seconds; call it off the UI thread.
pub fn generate_key() -> Result<PrivateKey> {
    Ok(PrivateKey::new(&mut rand::rng(), KEY_BITS)?)
}

/// Stores a private key as password-protected PKCS#8 PEM (scrypt + AES-256-CBC).
pub fn encrypt_key(key: &PrivateKey, password: &str) -> Result<String> {
    let pem = key.to_pkcs8_encrypted_pem(password, LineEnding::CRLF)?;
    Ok(pem.as_str().to_owned())
}

/// Loads a private key from password-protected PKCS#8 PEM.
pub fn decrypt_key(pem: &str, password: &str) -> Result<PrivateKey> {
    Ok(PrivateKey::from_pkcs8_encrypted_pem(pem, password)?)
}

fn escape_rdn_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for (index, ch) in value.chars().enumerate() {
        let leading_special = index == 0 && (ch == ' ' || ch == '#');
        if leading_special || matches!(ch, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// Subject data for a certification request to the ITSG trust center.
#[derive(Debug, Clone)]
pub struct RequestSubject {
    /// 9 digit IK of the practice.
    pub ik: String,
    /// Name of the practice or company.
    pub organisation: String,
    /// Contact person.
    pub contact: String,
}

impl RequestSubject {
    /// Subject name `C=DE, O=ITSG…, OU=<Firma>, OU=IK<IK>, CN=<Ansprechpartner>`.
    pub fn name(&self) -> Result<Name> {
        // RFC 4514 notation lists the most specific attribute first.
        let text = format!(
            "CN={},OU=IK{},OU={},O={},C=DE",
            escape_rdn_value(&self.contact),
            self.ik,
            escape_rdn_value(&self.organisation),
            ITSG_ORGANISATION,
        );
        Ok(Name::from_str(&text)?)
    }

    /// File name expected by the trust center: first eight IK digits plus `.p10`.
    pub fn request_file_name(&self) -> String {
        format!("{}.p10", self.ik.get(..8).unwrap_or(&self.ik))
    }
}

/// Creates a PKCS#10 certification request signed with RSASSA-PSS / SHA-256.
pub fn certification_request(key: &PrivateKey, subject: &RequestSubject) -> Result<Vec<u8>> {
    let builder = RequestBuilder::new(subject.name()?)?;
    let signer = rsa::pss::SigningKey::<Sha256>::new(key.clone());
    let request = builder.build_with_rng::<_, rsa::pss::Signature, _>(&signer, &mut rand::rng())?;
    Ok(request.to_der()?)
}

fn spki_of_key(key: &PrivateKey) -> Result<Vec<u8>> {
    Ok(key.to_public_key().to_public_key_der()?.into_vec())
}

fn spki_of_cert(cert: &Certificate) -> Result<Vec<u8>> {
    let spki: &SubjectPublicKeyInfoOwned = cert.tbs_certificate().subject_public_key_info();
    Ok(spki.to_der()?)
}

/// Reads certificates from a certification reply (PKCS#7 certs-only) or a plain certificate,
/// each in PEM or DER form.
pub fn read_certificates(bytes: &[u8]) -> Result<Vec<Certificate>> {
    let text = std::str::from_utf8(bytes).ok();
    if let Some(text) = text.filter(|t| t.contains("-----BEGIN CERTIFICATE-----")) {
        return Ok(Certificate::load_pem_chain(text.as_bytes())?);
    }
    let der = match text.filter(|t| t.contains("-----BEGIN")) {
        Some(text) => pem_body(text)?,
        None => bytes.to_vec(),
    };
    if let Ok(cert) = Certificate::from_der(&der) {
        return Ok(vec![cert]);
    }
    let content_info = ContentInfo::from_der(&der)?;
    let signed: SignedData = content_info.content.decode_as()?;
    Ok(signed
        .certificates
        .into_iter()
        .flat_map(|set| set.0.into_vec())
        .filter_map(|choice| match choice {
            cms::cert::CertificateChoices::Certificate(cert) => Some(cert),
            cms::cert::CertificateChoices::Other(_) => None,
        })
        .collect())
}

fn pem_body(text: &str) -> Result<Vec<u8>> {
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    <base64ct::Base64 as base64ct::Encoding>::decode_vec(body.trim()).map_err(|_| PkiError::Base64)
}

/// The own signing and decryption identity.
#[derive(Clone)]
pub struct Identity {
    /// Private key.
    pub key: PrivateKey,
    /// Own certificate issued by the trust center.
    pub certificate: Certificate,
    /// Issuer certificates (CA, root), embedded into signed messages.
    pub chain: Vec<Certificate>,
}

impl Identity {
    /// Builds an identity from a key and the certificates of a reply.
    ///
    /// The certificate whose public key matches `key` becomes the own certificate;
    /// all other certificates form the chain.
    pub fn from_key_and_certificates(key: PrivateKey, certs: Vec<Certificate>) -> Result<Self> {
        let own_spki = spki_of_key(&key)?;
        let mut certificate = None;
        let mut chain = Vec::new();
        for cert in certs {
            if certificate.is_none() && spki_of_cert(&cert)? == own_spki {
                certificate = Some(cert);
            } else {
                chain.push(cert);
            }
        }
        let certificate = certificate.ok_or(PkiError::NoMatchingCertificate)?;
        Ok(Self {
            key,
            certificate,
            chain,
        })
    }

    /// Checks that key and certificate belong together.
    pub fn check(&self) -> Result<()> {
        if spki_of_key(&self.key)? == spki_of_cert(&self.certificate)? {
            Ok(())
        } else {
            Err(PkiError::KeyMismatch)
        }
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field(
                "certificate",
                &self.certificate.tbs_certificate().subject().to_string(),
            )
            .field("chain", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// Parses a single certificate in PEM or DER form.
pub fn read_certificate(bytes: &[u8]) -> Result<Certificate> {
    if bytes.starts_with(b"-----BEGIN") {
        Ok(Certificate::from_pem(bytes)?)
    } else {
        Ok(Certificate::from_der(bytes)?)
    }
}

/// Profile of a self-signed test certificate without extensions.
struct TestProfile {
    name: Name,
}

impl x509_cert::builder::profile::BuilderProfile for TestProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.name.clone()
    }
    fn get_subject(&self) -> Name {
        self.name.clone()
    }
    fn build_extensions(
        &self,
        _spk: spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: spki::SubjectPublicKeyInfoRef<'_>,
        _tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        Ok(Vec::new())
    }
}

/// Creates a self-signed certificate for `key`, for trying out the program
/// before the trust center's certificate has arrived. Acceptance points do not
/// accept files signed with it.
pub fn test_certificate(
    key: &PrivateKey,
    subject: &RequestSubject,
    valid_days: u64,
) -> Result<Certificate> {
    let spki = SubjectPublicKeyInfoOwned::from_der(&spki_of_key(key)?)?;
    let serial: u32 = rand::random();
    let builder = x509_cert::builder::CertificateBuilder::new(
        TestProfile {
            name: subject.name()?,
        },
        x509_cert::serial_number::SerialNumber::from(serial | 1),
        x509_cert::time::Validity::from_now(std::time::Duration::from_secs(
            valid_days * 24 * 3600,
        ))?,
        spki,
    )?;
    let signer = rsa::pss::SigningKey::<Sha256>::new(key.clone());
    Ok(builder.build_with_rng::<_, rsa::pss::Signature, _>(&signer, &mut rand::rng())?)
}
