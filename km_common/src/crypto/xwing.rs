use super::evp_kem::{self, XWING_PUBLIC_KEY_LEN};
#[cfg(any(test, feature = "test-utils"))]
use crate::crypto::PrivateKey;
use crate::crypto::secret_box::SecretBox;
use crate::crypto::{PrivateKeyOps, PublicKeyOps, Status};
use crate::proto::{AeadAlgorithm, HpkeAlgorithm, KdfAlgorithm, KemAlgorithm};
use bssl_crypto::hpke;

/// X-Wing (ML-KEM-768 + X25519) public key implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XWingPublicKey(pub(crate) [u8; XWING_PUBLIC_KEY_LEN]);

impl AsRef<[u8]> for XWingPublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl PublicKeyOps for XWingPublicKey {
    fn hpke_seal_internal(
        &self,
        plaintext: &SecretBox,
        aad: &[u8],
        algo: &HpkeAlgorithm,
    ) -> Result<(Vec<u8>, Vec<u8>), Status> {
        let params = hpke_params(algo)?;

        let (mut sender_ctx, encapsulated_key) =
            hpke::SenderContext::new(&params, self.as_ref(), b"")
                .ok_or(Status::EncryptionFailure)?;

        let ciphertext = sender_ctx.seal(plaintext.as_slice(), aad);
        Ok((encapsulated_key, ciphertext))
    }

    /// X-Wing encapsulation has no ephemeral private key in the DHKEM sense, so
    /// `ephemeral_sk` must be `None`.
    #[cfg(any(test, feature = "test-utils"))]
    fn encap_internal(
        &self,
        ephemeral_sk: Option<&PrivateKey>,
    ) -> Result<(SecretBox, Vec<u8>), Status> {
        if ephemeral_sk.is_some() {
            return Err(Status::InvalidArgument);
        }
        evp_kem::encap(&self.0)
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// X-Wing (ML-KEM-768 + X25519) private key implementation, stored as the 32-byte seed.
#[derive(Debug)]
pub struct XWingPrivateKey(pub(crate) SecretBox);

impl From<XWingPrivateKey> for SecretBox {
    fn from(key: XWingPrivateKey) -> SecretBox {
        key.0
    }
}

impl PrivateKeyOps for XWingPrivateKey {
    /// Decapsulates the shared secret from an X-Wing ciphertext.
    ///
    /// A corrupted ML-KEM component does not return an error: ML-KEM's implicit rejection
    /// yields a pseudorandom secret instead, which later fails AEAD authentication.
    fn decaps_internal(&self, enc: &[u8]) -> Result<SecretBox, Status> {
        evp_kem::decap(self.0.as_slice(), enc)
    }

    fn hpke_open_internal(
        &self,
        enc: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
        algo: &HpkeAlgorithm,
    ) -> Result<SecretBox, Status> {
        let params = hpke_params(algo)?;

        let mut recipient_ctx = hpke::RecipientContext::new(&params, self.0.as_slice(), enc, b"")
            .ok_or(Status::DecryptionFailure)?;

        recipient_ctx
            .open(ciphertext, aad)
            .map(SecretBox::new)
            .ok_or(Status::DecryptionFailure)
    }
}

/// Returns the HPKE parameters for `algo`, or `UnsupportedAlgorithm` if it is not the X-Wing suite.
fn hpke_params(algo: &HpkeAlgorithm) -> Result<hpke::Params, Status> {
    match (
        KemAlgorithm::try_from(algo.kem),
        KdfAlgorithm::try_from(algo.kdf),
        AeadAlgorithm::try_from(algo.aead),
    ) {
        (
            Ok(KemAlgorithm::Mlkem768X25519),
            Ok(KdfAlgorithm::HkdfSha256),
            Ok(AeadAlgorithm::Aes256Gcm),
        ) => Ok(hpke::Params::new(
            hpke::Kem::XWing,
            hpke::Kdf::HkdfSha256,
            hpke::Aead::Aes256Gcm,
        )),
        _ => Err(Status::UnsupportedAlgorithm),
    }
}

/// Generates a new X-Wing keypair.
pub(crate) fn generate_keypair() -> (XWingPublicKey, XWingPrivateKey) {
    let (pk, sk) = hpke::Kem::XWing.generate_keypair();
    (
        XWingPublicKey(pk.try_into().expect("X-Wing public key must be 1216 bytes")),
        XWingPrivateKey(SecretBox::new(sk)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::evp_kem::{XWING_CIPHERTEXT_LEN, XWING_SEED_LEN};

    fn xwing_algo() -> HpkeAlgorithm {
        HpkeAlgorithm {
            kem: KemAlgorithm::Mlkem768X25519 as i32,
            kdf: KdfAlgorithm::HkdfSha256 as i32,
            aead: AeadAlgorithm::Aes256Gcm as i32,
        }
    }

    #[test]
    fn test_xwing_generate_keypair_sizes() {
        let (pk, sk) = generate_keypair();
        assert_eq!(pk.as_bytes().len(), XWING_PUBLIC_KEY_LEN);
        assert_eq!(SecretBox::from(sk).as_slice().len(), XWING_SEED_LEN);
    }

    #[test]
    fn test_xwing_key_types_encap_decap_roundtrip() {
        let (pk, sk) = generate_keypair();
        let (sender_ss, enc) = pk.encap_internal(None).expect("encap failed");
        let receiver_ss = sk.decaps_internal(&enc).expect("decap failed");
        assert_eq!(receiver_ss.as_slice(), sender_ss.as_slice());

        assert!(matches!(
            sk.decaps_internal(&enc[..XWING_CIPHERTEXT_LEN - 1]),
            Err(Status::DecapsulationFailure)
        ));
    }

    #[test]
    fn test_xwing_hpke_roundtrip_and_failures() {
        let (pk, sk) = generate_keypair();
        let (_, other_sk) = generate_keypair();
        let algo = xwing_algo();
        let pt = SecretBox::new(vec![7u8; 32]);

        let (enc, ct) = pk.hpke_seal_internal(&pt, b"aad", &algo).expect("seal");
        assert_eq!(enc.len(), XWING_CIPHERTEXT_LEN);
        assert_eq!(ct.len(), 32 + 16);
        let opened = sk
            .hpke_open_internal(&enc, &ct, b"aad", &algo)
            .expect("open");
        assert_eq!(opened.as_slice(), pt.as_slice());

        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 1;
        let mut bad_enc = enc.clone();
        bad_enc[0] ^= 1;
        for result in [
            sk.hpke_open_internal(&enc, &ct, b"wrong aad", &algo),
            sk.hpke_open_internal(&enc, &bad_ct, b"aad", &algo),
            sk.hpke_open_internal(&bad_enc, &ct, b"aad", &algo),
            sk.hpke_open_internal(&enc[1..], &ct, b"aad", &algo),
            other_sk.hpke_open_internal(&enc, &ct, b"aad", &algo),
        ] {
            assert!(matches!(result, Err(Status::DecryptionFailure)));
        }
    }

    #[test]
    fn test_xwing_hpke_seal_malformed_public_key() {
        let pk = XWingPublicKey([0xFF; XWING_PUBLIC_KEY_LEN]);
        assert!(matches!(
            pk.hpke_seal_internal(&SecretBox::new(vec![7u8; 32]), b"", &xwing_algo()),
            Err(Status::EncryptionFailure)
        ));
    }

    #[test]
    fn test_xwing_hpke_rejects_other_suites() {
        let (pk, sk) = generate_keypair();
        let pt = SecretBox::new(vec![7u8; 32]);
        let x25519_kem = HpkeAlgorithm {
            kem: KemAlgorithm::DhkemX25519HkdfSha256 as i32,
            ..xwing_algo()
        };
        let no_kdf = HpkeAlgorithm {
            kdf: KdfAlgorithm::Unspecified as i32,
            ..xwing_algo()
        };
        let no_aead = HpkeAlgorithm {
            aead: AeadAlgorithm::Unspecified as i32,
            ..xwing_algo()
        };
        for algo in [x25519_kem, no_kdf, no_aead] {
            assert!(matches!(
                pk.hpke_seal_internal(&pt, b"", &algo),
                Err(Status::UnsupportedAlgorithm)
            ));
            assert!(matches!(
                sk.hpke_open_internal(&[0u8; XWING_CIPHERTEXT_LEN], &[0u8; 48], b"", &algo),
                Err(Status::UnsupportedAlgorithm)
            ));
        }
    }
}
