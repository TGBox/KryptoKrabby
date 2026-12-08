//! Object identifiers and algorithm identifiers profiled by GGT Anlage 16.
//!
//! Encoding decisions follow the "Best Practice zur Security Schnittstelle":
//! - hash algorithm identifiers are encoded without the NULL parameter
//!   (both forms must be accepted on input, the ITSG certificates omit it),
//! - the PSS `trailerField` and the OAEP `pSourceFunc` are omitted (RFC 4055).

use der::Sequence;
use der::asn1::ObjectIdentifier;
use spki::AlgorithmIdentifierOwned;

use crate::Result;

/// `id-data` (PKCS#7 data content type).
pub const ID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
/// `id-signedData`.
pub const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
/// `id-envelopedData`.
pub const ID_ENVELOPED_DATA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.3");

/// SHA-256 (the only hash algorithm allowed by Anlage 16).
pub const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
/// RSASSA-PSS signature algorithm.
pub const ID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
/// RSAES-OAEP key transport algorithm.
pub const ID_RSAES_OAEP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.7");
/// MGF1 mask generation function.
pub const ID_MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
/// AES-256 in CBC mode.
pub const ID_AES256_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");

/// PKCS#9 `contentType` attribute.
pub const ID_ATTR_CONTENT_TYPE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
/// PKCS#9 `messageDigest` attribute.
pub const ID_ATTR_MESSAGE_DIGEST: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
/// PKCS#9 `signingTime` attribute.
pub const ID_ATTR_SIGNING_TIME: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");

/// PSS salt length for SHA-256 as required by Anlage 16 (BSI recommendation).
pub const PSS_SALT_LEN: u8 = 32;

/// `RSASSA-PSS-params` with explicit hash, MGF and salt length (trailer field omitted).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct PssParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    hash: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT")]
    mask_gen: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT")]
    salt_len: u8,
}

/// `RSAES-OAEP-params` with explicit hash and MGF (empty label, pSourceFunc omitted).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct OaepParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    hash: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT")]
    mask_gen: AlgorithmIdentifierOwned,
}

/// SHA-256 algorithm identifier (parameters absent).
pub fn sha256() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ID_SHA256,
        parameters: None,
    }
}

fn mgf1_sha256() -> Result<AlgorithmIdentifierOwned> {
    Ok(AlgorithmIdentifierOwned {
        oid: ID_MGF1,
        parameters: Some(der::Any::encode_from(&sha256())?),
    })
}

/// RSASSA-PSS with SHA-256, MGF1-SHA-256 and salt length 32.
pub fn rsassa_pss_sha256() -> Result<AlgorithmIdentifierOwned> {
    let params = PssParams {
        hash: sha256(),
        mask_gen: mgf1_sha256()?,
        salt_len: PSS_SALT_LEN,
    };
    Ok(AlgorithmIdentifierOwned {
        oid: ID_RSASSA_PSS,
        parameters: Some(der::Any::encode_from(&params)?),
    })
}

/// RSAES-OAEP with SHA-256 and MGF1-SHA-256.
pub fn rsaes_oaep_sha256() -> Result<AlgorithmIdentifierOwned> {
    let params = OaepParams {
        hash: sha256(),
        mask_gen: mgf1_sha256()?,
    };
    Ok(AlgorithmIdentifierOwned {
        oid: ID_RSAES_OAEP,
        parameters: Some(der::Any::encode_from(&params)?),
    })
}

/// AES-256-CBC with the given initialisation vector as parameter.
pub fn aes256_cbc(iv: &[u8; 16]) -> Result<AlgorithmIdentifierOwned> {
    let iv = der::asn1::OctetString::new(iv.as_slice())?;
    Ok(AlgorithmIdentifierOwned {
        oid: ID_AES256_CBC,
        parameters: Some(der::Any::encode_from(&iv)?),
    })
}
