//! Trust store built from the ITSG certificate lists and revocation lists.

use std::time::SystemTime;

use der::asn1::ObjectIdentifier;
use der::{Decode, DecodePem, Encode};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::crl::CertificateList;
use x509_cert::ext::pkix::name::DirectoryString;
use x509_cert::name::Name;

use crate::signature::{verify, verify_certificate};
use crate::{PkiError, Result};

const ID_OU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.11");

/// SHA-256 fingerprints of the root certificates "Datenaustausch im Gesundheits- und
/// Sozialwesen" (serial 0x50, valid until 2029, and 0x5A, valid until 2033).
///
/// Taken from `https://trustcenter-data.itsg.de/dale/annahme-rsa4096.key` on 2026-12-08.
/// Compare them with the fingerprints the ITSG publishes before relying on them.
pub const ITSG_ROOT_FINGERPRINTS: [[u8; 32]; 2] = [
    [
        0x42, 0x6f, 0xcf, 0xde, 0x08, 0xb8, 0x77, 0x5f, 0x2e, 0x1f, 0xb9, 0xf5, 0xbf, 0x48, 0xe1,
        0xa8, 0x0b, 0xc2, 0xc3, 0xe3, 0xb7, 0x12, 0x91, 0xf9, 0x67, 0xb7, 0x53, 0x5b, 0x94, 0xfd,
        0x89, 0xd8,
    ],
    [
        0x2b, 0xab, 0xf3, 0x39, 0xf3, 0xc5, 0x06, 0x23, 0xa1, 0x0b, 0x11, 0x6d, 0x6b, 0x97, 0xdd,
        0x46, 0x29, 0xd5, 0xb2, 0x29, 0x64, 0x81, 0x10, 0x63, 0x4b, 0x18, 0x8d, 0x04, 0xe6, 0x49,
        0x5b, 0x3b,
    ],
];

/// Maximum chain length (participant, CA, root).
const MAX_CHAIN: usize = 4;

/// SHA-256 fingerprint of a certificate.
pub fn fingerprint(cert: &Certificate) -> Result<[u8; 32]> {
    Ok(Sha256::digest(cert.to_der()?).into())
}

/// Reads a certificate list: PEM, or the ITSG format of Base64 blocks separated by blank lines.
pub fn parse_key_list(text: &str) -> Result<Vec<Certificate>> {
    if text.contains("-----BEGIN CERTIFICATE-----") {
        return Ok(Certificate::load_pem_chain(text.as_bytes())?);
    }
    let normalized = text.replace('\r', "");
    normalized
        .split("\n\n")
        .map(|block| block.split_whitespace().collect::<String>())
        .filter(|block| !block.is_empty())
        .map(|block| {
            let der = <base64ct::Base64 as base64ct::Encoding>::decode_vec(&block)
                .map_err(|_| PkiError::Base64)?;
            Ok(Certificate::from_der(&der)?)
        })
        .collect()
}

/// Reads a revocation list in PEM or DER form.
pub fn parse_crl(bytes: &[u8]) -> Result<CertificateList> {
    if bytes.starts_with(b"-----BEGIN") {
        Ok(CertificateList::from_pem(bytes)?)
    } else {
        Ok(CertificateList::from_der(bytes)?)
    }
}

/// The IK of a participant certificate (subject attribute `OU=IK<9 digits>`).
pub fn ik_of(cert: &Certificate) -> Option<String> {
    ik_of_name(cert.tbs_certificate().subject())
}

fn ik_of_name(name: &Name) -> Option<String> {
    name.iter()
        .filter(|atv| atv.oid == ID_OU)
        .filter_map(|atv| atv.value.decode_as::<DirectoryString>().ok())
        .map(|value| value.value().into_owned())
        .find_map(|ou| {
            let digits = ou.strip_prefix("IK")?;
            (digits.len() == 9 && digits.bytes().all(|b| b.is_ascii_digit()))
                .then(|| digits.to_owned())
        })
}

fn valid_at(cert: &Certificate, at: SystemTime) -> bool {
    let validity = cert.tbs_certificate().validity();
    validity.not_before.to_system_time() <= at && at <= validity.not_after.to_system_time()
}

fn label(cert: &Certificate) -> String {
    cert.tbs_certificate().subject().to_string()
}

/// Certificates of the trust center, pinned roots and revocation lists.
#[derive(Debug, Clone)]
pub struct TrustStore {
    anchors: Vec<Certificate>,
    certificates: Vec<Certificate>,
    crls: Vec<CertificateList>,
    require_crl: bool,
}

impl TrustStore {
    /// Creates a store that trusts roots with the given fingerprints.
    ///
    /// Roots are picked from the certificates added later.
    pub fn new(require_crl: bool) -> Self {
        Self {
            anchors: Vec::new(),
            certificates: Vec::new(),
            crls: Vec::new(),
            require_crl,
        }
    }

    /// Adds certificates; self-signed ones whose fingerprint is in `pinned` become anchors.
    pub fn add_certificates(
        &mut self,
        certs: impl IntoIterator<Item = Certificate>,
        pinned: &[[u8; 32]],
    ) -> Result<()> {
        for cert in certs {
            if pinned.contains(&fingerprint(&cert)?) {
                self.anchors.push(cert.clone());
            }
            if !self.certificates.contains(&cert) {
                self.certificates.push(cert);
            }
        }
        Ok(())
    }

    /// Adds a revocation list after checking its signature against a known CA.
    pub fn add_crl(&mut self, crl: CertificateList) -> Result<()> {
        let tbs = crl.tbs_cert_list.to_der()?;
        let issuer_name = &crl.tbs_cert_list.issuer;
        let signed_by_known_ca = self
            .certificates
            .iter()
            .filter(|ca| ca.tbs_certificate().subject() == issuer_name)
            .any(|ca| {
                verify(
                    &tbs,
                    &crl.signature_algorithm,
                    crl.signature.raw_bytes(),
                    ca,
                    "Sperrliste",
                )
                .is_ok()
            });
        if !signed_by_known_ca {
            return Err(PkiError::BadSignature(format!(
                "Sperrliste von {issuer_name}"
            )));
        }
        self.crls.push(crl);
        Ok(())
    }

    /// All certificates in the store.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    fn check_revocation(
        &self,
        cert: &Certificate,
        issuer: &Certificate,
        at: SystemTime,
    ) -> Result<()> {
        let issuer_name = issuer.tbs_certificate().subject();
        let current: Vec<&CertificateList> = self
            .crls
            .iter()
            .filter(|crl| &crl.tbs_cert_list.issuer == issuer_name)
            .filter(|crl| {
                crl.tbs_cert_list
                    .next_update
                    .is_none_or(|next| at <= next.to_system_time())
            })
            .collect();
        if current.is_empty() {
            return if self.require_crl {
                Err(PkiError::MissingCrl(issuer_name.to_string()))
            } else {
                Ok(())
            };
        }
        let serial = cert.tbs_certificate().serial_number();
        let revoked = current.iter().any(|crl| {
            crl.tbs_cert_list
                .revoked_certificates
                .iter()
                .flatten()
                .any(|entry| &entry.serial_number == serial)
        });
        if revoked {
            Err(PkiError::Revoked(label(cert)))
        } else {
            Ok(())
        }
    }

    /// Validates `cert` up to a pinned root: signatures, validity at `at` and
    /// revocation of participant certificates. Returns the chain without the root.
    pub fn validate(&self, cert: &Certificate, at: SystemTime) -> Result<Vec<Certificate>> {
        let mut chain = Vec::new();
        let mut current = cert.clone();
        for _ in 0..MAX_CHAIN {
            if !valid_at(&current, at) {
                return Err(PkiError::Expired(label(&current)));
            }
            if self.anchors.contains(&current) {
                verify_certificate(&current, &current)?;
                return Ok(chain);
            }
            let issuer_name = current.tbs_certificate().issuer();
            let issuer = self
                .certificates
                .iter()
                .filter(|c| c.tbs_certificate().subject() == issuer_name)
                .filter(|c| valid_at(c, at))
                .find(|c| verify_certificate(&current, c).is_ok())
                .ok_or_else(|| PkiError::UntrustedChain(label(&current)))?
                .clone();
            if chain.is_empty() {
                self.check_revocation(&current, &issuer, at)?;
            }
            chain.push(issuer.clone());
            current = issuer;
        }
        Err(PkiError::UntrustedChain(label(cert)))
    }

    /// The valid certificate of the participant `ik`, preferring the newest one.
    pub fn certificate_for_ik(&self, ik: &str, at: SystemTime) -> Result<Certificate> {
        let mut candidates: Vec<&Certificate> = self
            .certificates
            .iter()
            .filter(|c| ik_of(c).as_deref() == Some(ik))
            .collect();
        candidates.sort_by_key(|c| {
            std::cmp::Reverse(c.tbs_certificate().validity().not_before.to_system_time())
        });
        candidates
            .into_iter()
            .find(|c| self.validate(c, at).is_ok())
            .cloned()
            .ok_or_else(|| PkiError::NoCertificateForIk(ik.to_owned()))
    }
}
