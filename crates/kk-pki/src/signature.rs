//! Verification of certificate and CRL signatures.

use der::asn1::ObjectIdentifier;
use der::{Encode, Sequence};
use rsa::PublicKey;
use rsa::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

use crate::{PkiError, Result};

const ID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const ID_SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");

/// Relevant part of `RSASSA-PSS-params`; absent fields would mean SHA-1 and are rejected.
#[derive(Sequence)]
struct PssParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    hash: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    mask_gen: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    salt_len: Option<u32>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    trailer: Option<u32>,
}

pub(crate) fn public_key(cert: &Certificate) -> Result<PublicKey> {
    let spki = cert.tbs_certificate().subject_public_key_info().to_der()?;
    Ok(PublicKey::from_public_key_der(&spki)?)
}

fn check_pss_params(alg: &AlgorithmIdentifierOwned) -> Result<()> {
    let unsupported = || PkiError::UnsupportedAlgorithm("RSASSA-PSS ohne SHA-256".to_owned());
    let params: PssParams = alg
        .parameters
        .as_ref()
        .ok_or_else(unsupported)?
        .decode_as()?;
    let hash_ok = params.hash.is_some_and(|h| h.oid == ID_SHA256);
    let mgf_hash_ok = params
        .mask_gen
        .and_then(|mgf| mgf.parameters)
        .and_then(|p| p.decode_as::<AlgorithmIdentifierOwned>().ok())
        .is_some_and(|h| h.oid == ID_SHA256);
    let trailer_ok = params.trailer.is_none_or(|t| t == 1);
    let salt_ok = params.salt_len.is_some_and(|s| s == 32);
    if hash_ok && mgf_hash_ok && trailer_ok && salt_ok {
        Ok(())
    } else {
        Err(unsupported())
    }
}

/// Verifies `signature` over `signed` with the key of `issuer`.
pub(crate) fn verify(
    signed: &[u8],
    algorithm: &AlgorithmIdentifierOwned,
    signature: &[u8],
    issuer: &Certificate,
    what: &str,
) -> Result<()> {
    let key = public_key(issuer)?;
    let bad = || PkiError::BadSignature(what.to_owned());
    if algorithm.oid == ID_RSASSA_PSS {
        check_pss_params(algorithm)?;
        key.pss_verify::<Sha256>(signed, signature)
            .map_err(|_| bad())
    } else if algorithm.oid == ID_SHA256_WITH_RSA {
        key.verify(
            rsa::Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(signed),
            signature,
        )
        .map_err(|_| bad())
    } else {
        Err(PkiError::UnsupportedAlgorithm(algorithm.oid.to_string()))
    }
}

/// Checks that `cert` was signed by `issuer`.
pub(crate) fn verify_certificate(cert: &Certificate, issuer: &Certificate) -> Result<()> {
    let tbs = cert.tbs_certificate().to_der()?;
    verify(
        &tbs,
        cert.signature_algorithm(),
        cert.signature().raw_bytes(),
        issuer,
        &cert.tbs_certificate().subject().to_string(),
    )
}
