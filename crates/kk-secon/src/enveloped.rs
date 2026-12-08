//! `EnvelopedData` according to Anlage 16, chapter 3.2.2.

use aes::Aes256;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::enveloped_data::{
    EncryptedContentInfo, EnvelopedData, KeyTransRecipientInfo, RecipientIdentifier, RecipientInfo,
    RecipientInfos,
};
use der::asn1::{OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use rand::CryptoRng;
use rsa::PrivateKey;
use sha2::Sha256;
use x509_cert::Certificate;

use crate::algorithms::{self, ID_AES256_CBC, ID_ENVELOPED_DATA, ID_RSAES_OAEP, ID_SIGNED_DATA};
use crate::signed::{issuer_and_serial, public_key};
use crate::{Result, SeconError};

/// Encrypts `content` (normally a `SignedData` message) for all `recipients`.
///
/// Returns a DER encoded `ContentInfo` of type `EnvelopedData`.
pub fn encrypt_with_rng<R: CryptoRng + ?Sized>(
    rng: &mut R,
    content: &[u8],
    recipients: &[Certificate],
) -> Result<Vec<u8>> {
    if recipients.is_empty() {
        return Err(SeconError::NoRecipients);
    }

    let mut cek = [0u8; 32];
    let mut iv = [0u8; 16];
    rng.fill_bytes(&mut cek);
    rng.fill_bytes(&mut iv);

    let encrypted =
        cbc::Encryptor::<Aes256>::new(&cek.into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(content);

    let mut recip_infos = SetOfVec::new();
    for cert in recipients {
        let enc_key = public_key(cert)?.oaep_encrypt_with_rng::<Sha256, _>(rng, &cek)?;
        recip_infos.insert(RecipientInfo::Ktri(KeyTransRecipientInfo {
            version: CmsVersion::V0,
            rid: RecipientIdentifier::IssuerAndSerialNumber(issuer_and_serial(cert)),
            key_enc_alg: algorithms::rsaes_oaep_sha256()?,
            enc_key: OctetString::new(enc_key)?,
        }))?;
    }
    cek.fill(0);

    let enveloped = EnvelopedData {
        version: CmsVersion::V0,
        originator_info: None,
        recip_infos: RecipientInfos(recip_infos),
        encrypted_content: EncryptedContentInfo {
            content_type: ID_SIGNED_DATA,
            content_enc_alg: algorithms::aes256_cbc(&iv)?,
            encrypted_content: Some(OctetString::new(encrypted)?),
        },
        unprotected_attrs: None,
    };

    let content_info = ContentInfo {
        content_type: ID_ENVELOPED_DATA,
        content: Any::encode_from(&enveloped)?,
    };
    Ok(content_info.to_der()?)
}

/// Encrypts `content` using the operating system random number generator.
pub fn encrypt(content: &[u8], recipients: &[Certificate]) -> Result<Vec<u8>> {
    encrypt_with_rng(&mut rand::rng(), content, recipients)
}

/// Decrypts a DER encoded `EnvelopedData` message with the recipient's key.
pub fn decrypt(message: &[u8], certificate: &Certificate, key: &PrivateKey) -> Result<Vec<u8>> {
    let content_info = ContentInfo::from_der(message)?;
    if content_info.content_type != ID_ENVELOPED_DATA {
        return Err(SeconError::Profile("kein EnvelopedData"));
    }
    let enveloped: EnvelopedData = content_info.content.decode_as()?;

    let own_id = issuer_and_serial(certificate);
    let enc_key = enveloped
        .recip_infos
        .0
        .iter()
        .find_map(|info| match info {
            RecipientInfo::Ktri(ktri)
                if ktri.rid == RecipientIdentifier::IssuerAndSerialNumber(own_id.clone()) =>
            {
                Some(ktri)
            }
            _ => None,
        })
        .ok_or(SeconError::NotARecipient)?;
    if enc_key.key_enc_alg.oid != ID_RSAES_OAEP {
        return Err(SeconError::Profile(
            "Schlüsseltransport muss RSAES-OAEP sein",
        ));
    }

    let content_alg = &enveloped.encrypted_content.content_enc_alg;
    if content_alg.oid != ID_AES256_CBC {
        return Err(SeconError::Profile(
            "Inhaltsverschlüsselung muss AES-256-CBC sein",
        ));
    }
    let iv: [u8; 16] = content_alg
        .parameters
        .as_ref()
        .ok_or(SeconError::Profile("Initialisierungsvektor fehlt"))?
        .decode_as::<OctetString>()?
        .as_bytes()
        .try_into()
        .map_err(|_| SeconError::Profile("Initialisierungsvektor hat falsche Länge"))?;

    let mut cek = key
        .oaep_decrypt::<Sha256>(enc_key.enc_key.as_bytes())
        .map_err(|_| SeconError::Decryption)?;
    let cek_array: [u8; 32] = cek
        .as_slice()
        .try_into()
        .map_err(|_| SeconError::Decryption)?;
    cek.fill(0);

    let ciphertext = enveloped
        .encrypted_content
        .encrypted_content
        .as_ref()
        .ok_or(SeconError::Profile("verschlüsselter Inhalt fehlt"))?;
    cbc::Decryptor::<Aes256>::new(&cek_array.into(), &iv.into())
        .decrypt_padded_vec::<Pkcs7>(ciphertext.as_bytes())
        .map_err(|_| SeconError::Decryption)
}
