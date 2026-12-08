//! `SignedData` according to Anlage 16, chapter 3.2.1.

use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::{OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use rand::CryptoRng;
use rsa::pkcs8::DecodePublicKey;
use rsa::{PrivateKey, PublicKey};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::attr::Attribute;
use x509_cert::time::Time;

use crate::algorithms::{
    self, ID_ATTR_CONTENT_TYPE, ID_ATTR_MESSAGE_DIGEST, ID_ATTR_SIGNING_TIME, ID_DATA,
    ID_RSASSA_PSS, ID_SHA256, ID_SIGNED_DATA,
};
use crate::{Result, SeconError};

/// The signing party: its certificate, the issuing chain and the private key.
pub struct Signer<'a> {
    /// Certificate belonging to `key`.
    pub certificate: &'a Certificate,
    /// Certificates of the certification path (CA, PCA), embedded in the message.
    pub chain: &'a [Certificate],
    /// Private RSA key of the sender.
    pub key: &'a PrivateKey,
}

/// Result of a successful signature check.
#[derive(Debug, Clone)]
pub struct Verified {
    /// The signed content.
    pub content: Vec<u8>,
    /// Certificate of the signer, taken from the message.
    ///
    /// The signature is mathematically valid for this certificate. Whether the
    /// certificate itself is trustworthy (chain, revocation) must be checked
    /// separately against the trust center lists.
    pub signer: Certificate,
}

pub(crate) fn issuer_and_serial(cert: &Certificate) -> IssuerAndSerialNumber {
    let tbs = cert.tbs_certificate();
    IssuerAndSerialNumber {
        issuer: tbs.issuer().clone(),
        serial_number: tbs.serial_number().clone(),
    }
}

pub(crate) fn public_key(cert: &Certificate) -> Result<PublicKey> {
    let spki = cert.tbs_certificate().subject_public_key_info().to_der()?;
    Ok(PublicKey::from_public_key_der(&spki)?)
}

fn attribute(oid: der::asn1::ObjectIdentifier, value: Any) -> Result<Attribute> {
    let mut values = SetOfVec::new();
    values.insert(value)?;
    Ok(Attribute { oid, values })
}

/// Signs `content` and returns a DER encoded `ContentInfo` of type `SignedData`.
pub fn sign_with_rng<R: CryptoRng + ?Sized>(
    rng: &mut R,
    content: &[u8],
    signer: &Signer<'_>,
) -> Result<Vec<u8>> {
    let digest = Sha256::digest(content);

    let mut signed_attrs = SetOfVec::new();
    signed_attrs.insert(attribute(
        ID_ATTR_CONTENT_TYPE,
        Any::encode_from(&ID_DATA)?,
    )?)?;
    signed_attrs.insert(attribute(
        ID_ATTR_MESSAGE_DIGEST,
        Any::encode_from(&OctetString::new(digest.as_slice())?)?,
    )?)?;
    signed_attrs.insert(attribute(
        ID_ATTR_SIGNING_TIME,
        Any::encode_from(&Time::now()?)?,
    )?)?;

    // The signature covers the DER encoding of the attributes as SET OF (RFC 5652, 5.4).
    let attrs_hash = Sha256::digest(signed_attrs.to_der()?);
    let signature = signer
        .key
        .pss_sign_prehash_with_rng::<Sha256, _>(rng, &attrs_hash)?;

    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(issuer_and_serial(signer.certificate)),
        digest_alg: algorithms::sha256(),
        signed_attrs: Some(signed_attrs),
        signature_algorithm: algorithms::rsassa_pss_sha256()?,
        signature: OctetString::new(signature)?,
        unsigned_attrs: None,
    };

    let mut certificates = SetOfVec::new();
    certificates.insert(CertificateChoices::Certificate(signer.certificate.clone()))?;
    for cert in signer.chain {
        certificates.insert(CertificateChoices::Certificate(cert.clone()))?;
    }

    let mut digest_algorithms = SetOfVec::new();
    digest_algorithms.insert(algorithms::sha256())?;
    let mut signer_infos = SetOfVec::new();
    signer_infos.insert(signer_info)?;

    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_DATA,
            econtent: Some(Any::encode_from(&OctetString::new(content)?)?),
        },
        certificates: Some(CertificateSet(certificates)),
        crls: None,
        signer_infos: SignerInfos(signer_infos),
    };

    let content_info = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data)?,
    };
    Ok(content_info.to_der()?)
}

/// Signs `content` using the operating system random number generator.
pub fn sign(content: &[u8], signer: &Signer<'_>) -> Result<Vec<u8>> {
    sign_with_rng(&mut rand::rng(), content, signer)
}

/// Checks a DER encoded `SignedData` message and returns its content and signer.
pub fn verify(message: &[u8]) -> Result<Verified> {
    let content_info = ContentInfo::from_der(message)?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(SeconError::Profile("kein SignedData"));
    }
    let signed_data: SignedData = content_info.content.decode_as()?;

    let econtent = signed_data
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or(SeconError::Profile("signierter Inhalt fehlt"))?;
    let content: Vec<u8> = econtent.decode_as::<OctetString>()?.into_bytes().into();

    let signer_info = match signed_data.signer_infos.0.as_slice() {
        [single] => single,
        _ => return Err(SeconError::Profile("genau eine Signatur erwartet")),
    };
    if signer_info.digest_alg.oid != ID_SHA256 {
        return Err(SeconError::Profile("Hashverfahren muss SHA-256 sein"));
    }
    if signer_info.signature_algorithm.oid != ID_RSASSA_PSS {
        return Err(SeconError::Profile(
            "Signaturverfahren muss RSASSA-PSS sein",
        ));
    }

    let SignerIdentifier::IssuerAndSerialNumber(sid) = &signer_info.sid else {
        return Err(SeconError::Profile(
            "Signierer muss per IssuerAndSerialNumber benannt sein",
        ));
    };
    let signer = signed_data
        .certificates
        .as_ref()
        .into_iter()
        .flat_map(|set| set.0.iter())
        .find_map(|choice| match choice {
            CertificateChoices::Certificate(cert) if issuer_and_serial(cert) == *sid => {
                Some(cert.clone())
            }
            _ => None,
        })
        .ok_or(SeconError::Profile("Zertifikat des Signierers fehlt"))?;

    let signed_input = match &signer_info.signed_attrs {
        Some(attrs) => {
            let expected = Sha256::digest(&content);
            let message_digest = attrs
                .iter()
                .find(|attr| attr.oid == ID_ATTR_MESSAGE_DIGEST)
                .and_then(|attr| attr.values.iter().next())
                .ok_or(SeconError::Profile("Attribut messageDigest fehlt"))?
                .decode_as::<OctetString>()?;
            if message_digest.as_bytes() != expected.as_slice() {
                return Err(SeconError::InvalidSignature);
            }
            attrs.to_der()?
        }
        None => content.clone(),
    };

    public_key(&signer)?
        .pss_verify::<Sha256>(&signed_input, signer_info.signature.as_bytes())
        .map_err(|_| SeconError::InvalidSignature)?;

    Ok(Verified { content, signer })
}
