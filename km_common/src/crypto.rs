use crate::proto::{HpkeAlgorithm, KemAlgorithm, Status};
pub mod secret_box;
use crate::crypto::evp_kem::{XWING_PUBLIC_KEY_LEN, XWING_SEED_LEN};
use crate::crypto::secret_box::SecretBox;
use clear_on_drop::clear_stack_on_return;

mod evp_kem;
mod x25519;
mod xwing;
pub use x25519::{X25519PrivateKey, X25519PublicKey};
pub use xwing::{XWingPrivateKey, XWingPublicKey};

// Stack pages (4096 B each) scrubbed on return from cryptographic operations.
// Peak X-Wing stack depths with BoringSSL 0.20261208.0 (x86_64 release), measured at
// runtime by filling the unused stack with a pattern and finding the deepest byte touched:
// - keygen:    9.7 KiB
// - decap:     14.7 KiB
// - hpke_open: 14.9 KiB
// - hpke_seal: 17.0 KiB
// 6 pages (24 KiB) covers all of these with ~7 KiB headroom. Re-measure when bumping BoringSSL.
const CLEAR_STACK_PAGES: usize = 6;

/// A trait for public keys with algorithm-specific implementations.
pub(crate) trait PublicKeyOps: Send + Sync {
    /// Encrypts a plaintext using HPKE.
    ///
    /// Returns a tuple containing the encapsulated key and the ciphertext respectively.
    fn hpke_seal_internal(
        &self,
        plaintext: &SecretBox,
        aad: &[u8],
        algo: &HpkeAlgorithm,
    ) -> Result<(Vec<u8>, Vec<u8>), Status>;

    #[cfg(any(test, feature = "test-utils"))]
    /// Performs the KEM encapsulation operation.
    ///
    /// Returns a tuple containing the shared secret as a `SecretBox` and the encapsulated key respectively.
    ///
    /// For DHKEM, `ephemeral_sk` is used as the ephemeral private key if provided; otherwise a
    /// random one is generated. X-Wing does not support it and returns `InvalidArgument`.
    fn encap_internal(
        &self,
        ephemeral_sk: Option<&PrivateKey>,
    ) -> Result<(SecretBox, Vec<u8>), Status>;

    /// Returns the raw bytes of the public key.
    fn as_bytes(&self) -> &[u8];
}

/// A trait for private keys with algorithm-specific implementations.
pub(crate) trait PrivateKeyOps: Send + Sync {
    /// Decapsulates the shared secret from an encapsulated key.
    ///
    /// Returns the decapsulated shared secret as a `SecretBox`.
    fn decaps_internal(&self, enc: &[u8]) -> Result<SecretBox, Status>;

    /// Decrypts a ciphertext using HPKE.
    ///
    /// Returns the decrypted plaintext as a `SecretBox`.
    fn hpke_open_internal(
        &self,
        enc: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
        algo: &HpkeAlgorithm,
    ) -> Result<SecretBox, Status>;
}

/// A wrapper enum for different public key types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    X25519(X25519PublicKey),
    XWing(Box<XWingPublicKey>),
}

impl PublicKey {
    /// Constructs a `PublicKey` validated against the expected length for `kem`.
    pub fn from_bytes(kem: KemAlgorithm, value: Vec<u8>) -> Result<Self, Status> {
        match kem {
            KemAlgorithm::DhkemX25519HkdfSha256 => {
                let bytes: [u8; 32] = value.try_into().map_err(|_| Status::InvalidArgument)?;
                Ok(PublicKey::X25519(X25519PublicKey(bytes)))
            }
            KemAlgorithm::Mlkem768X25519 => {
                let bytes: [u8; XWING_PUBLIC_KEY_LEN] =
                    value.try_into().map_err(|_| Status::InvalidArgument)?;
                Ok(PublicKey::XWing(Box::new(XWingPublicKey(bytes))))
            }
            KemAlgorithm::Unspecified => Err(Status::UnsupportedAlgorithm),
        }
    }

    /// Returns the raw bytes of the public key.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            PublicKey::X25519(pk) => pk.as_bytes(),
            PublicKey::XWing(pk) => pk.as_bytes(),
        }
    }
}

impl PublicKeyOps for PublicKey {
    fn hpke_seal_internal(
        &self,
        plaintext: &SecretBox,
        aad: &[u8],
        algo: &HpkeAlgorithm,
    ) -> Result<(Vec<u8>, Vec<u8>), Status> {
        match self {
            PublicKey::X25519(pk) => pk.hpke_seal_internal(plaintext, aad, algo),
            PublicKey::XWing(pk) => pk.hpke_seal_internal(plaintext, aad, algo),
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn encap_internal(
        &self,
        ephemeral_sk: Option<&PrivateKey>,
    ) -> Result<(SecretBox, Vec<u8>), Status> {
        match self {
            PublicKey::X25519(pk) => pk.encap_internal(ephemeral_sk),
            PublicKey::XWing(pk) => pk.encap_internal(ephemeral_sk),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// A wrapper enum for different private key types.
#[derive(Debug)]
pub enum PrivateKey {
    X25519(X25519PrivateKey),
    XWing(XWingPrivateKey),
}

impl PrivateKey {
    /// Constructs a `PrivateKey` from raw secret bytes using the expected `kem`.
    pub fn from_secret(kem: KemAlgorithm, secret: SecretBox) -> Result<Self, Status> {
        match kem {
            KemAlgorithm::DhkemX25519HkdfSha256 if secret.as_slice().len() == 32 => {
                Ok(PrivateKey::X25519(X25519PrivateKey(secret)))
            }
            KemAlgorithm::Mlkem768X25519 if secret.as_slice().len() == XWING_SEED_LEN => {
                Ok(PrivateKey::XWing(XWingPrivateKey(secret)))
            }
            KemAlgorithm::DhkemX25519HkdfSha256 | KemAlgorithm::Mlkem768X25519 => {
                Err(Status::InvalidKey)
            }
            KemAlgorithm::Unspecified => Err(Status::UnsupportedAlgorithm),
        }
    }
}

impl From<PrivateKey> for SecretBox {
    fn from(key: PrivateKey) -> SecretBox {
        match key {
            PrivateKey::X25519(sk) => SecretBox::from(sk),
            PrivateKey::XWing(sk) => SecretBox::from(sk),
        }
    }
}

impl PrivateKeyOps for PrivateKey {
    fn decaps_internal(&self, enc: &[u8]) -> Result<SecretBox, Status> {
        match self {
            PrivateKey::X25519(sk) => sk.decaps_internal(enc),
            PrivateKey::XWing(sk) => sk.decaps_internal(enc),
        }
    }

    fn hpke_open_internal(
        &self,
        enc: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
        algo: &HpkeAlgorithm,
    ) -> Result<SecretBox, Status> {
        match self {
            PrivateKey::X25519(sk) => sk.hpke_open_internal(enc, ciphertext, aad, algo),
            PrivateKey::XWing(sk) => sk.hpke_open_internal(enc, ciphertext, aad, algo),
        }
    }
}

/// Generates a keypair for the given KEM algorithm.
///
/// Returns a tuple containing the public and private keys respectively.
pub fn generate_keypair(algo: KemAlgorithm) -> Result<(PublicKey, PrivateKey), Status> {
    clear_stack_on_return(CLEAR_STACK_PAGES, || match algo {
        KemAlgorithm::DhkemX25519HkdfSha256 => {
            let (pk, sk) = x25519::generate_keypair();
            Ok((PublicKey::X25519(pk), PrivateKey::X25519(sk)))
        }
        KemAlgorithm::Mlkem768X25519 => {
            let (pk, sk) = xwing::generate_keypair();
            Ok((PublicKey::XWing(Box::new(pk)), PrivateKey::XWing(sk)))
        }
        KemAlgorithm::Unspecified => Err(Status::UnsupportedAlgorithm),
    })
}

/// Encapsulates the shared secret using the specified public key.
///
/// Returns the shared secret as a `SecretBox` and the encapsulated key respectively.
#[cfg(any(test, feature = "test-utils"))]
pub fn encap(pub_key: &PublicKey) -> Result<(SecretBox, Vec<u8>), Status> {
    clear_stack_on_return(CLEAR_STACK_PAGES, || pub_key.encap_internal(None))
}

/// Decapsulates the shared secret from an encapsulated key using the specified private key.
///
/// Returns the decapsulated shared secret as a `SecretBox`.
pub fn decaps(priv_key: &PrivateKey, enc: &[u8]) -> Result<SecretBox, Status> {
    clear_stack_on_return(CLEAR_STACK_PAGES, || priv_key.decaps_internal(enc))
}

/// Decrypts a ciphertext using HPKE (Hybrid Public Key Encryption).
///
/// Returns the decrypted plaintext as a `SecretBox`.
pub fn hpke_open(
    priv_key: &PrivateKey,
    enc: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
    algo: &HpkeAlgorithm,
) -> Result<SecretBox, Status> {
    clear_stack_on_return(CLEAR_STACK_PAGES, || {
        priv_key.hpke_open_internal(enc, ciphertext, aad, algo)
    })
}

/// Encrypts a plaintext using HPKE (Hybrid Public Key Encryption).
///
/// Returns a tuple containing the encapsulated key and the ciphertext.
pub fn hpke_seal(
    pub_key: &PublicKey,
    plaintext: &SecretBox,
    aad: &[u8],
    algo: &HpkeAlgorithm,
) -> Result<(Vec<u8>, Vec<u8>), Status> {
    clear_stack_on_return(CLEAR_STACK_PAGES, || {
        pub_key.hpke_seal_internal(plaintext, aad, algo)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{AeadAlgorithm, KdfAlgorithm};
    use bssl_crypto::hpke;

    #[test]
    fn test_decaps_wrapper() {
        let kem_algo = KemAlgorithm::DhkemX25519HkdfSha256;
        let (pk_r, sk_r) = generate_keypair(kem_algo).expect("KEM generation failed");

        let hpke_kem = hpke::Kem::X25519HkdfSha256;
        let hpke_kdf = hpke::Kdf::HkdfSha256;
        let hpke_aead = hpke::Aead::Aes256Gcm;
        let params = hpke::Params::new(hpke_kem, hpke_kdf, hpke_aead);

        let (_sender_ctx, enc) = hpke::SenderContext::new(&params, pk_r.as_bytes(), b"")
            .expect("HPKE setup sender failed");

        let result = decaps(&sk_r, &enc).expect("Decaps wrapper failed");
        assert_eq!(result.as_slice().len(), 32);
    }

    #[test]
    fn test_decaps_unsupported() {
        let kem_algo = KemAlgorithm::DhkemX25519HkdfSha256;
        let (_pk_r, sk_r) = generate_keypair(kem_algo).expect("KEM generation failed");

        let enc = [0u8; 32];
        let algo = HpkeAlgorithm {
            kem: KemAlgorithm::Unspecified as i32,
            kdf: KdfAlgorithm::HkdfSha256 as i32,
            aead: AeadAlgorithm::Aes256Gcm as i32,
        };

        let result = hpke_open(&sk_r, &enc, &[], &[], &algo);
        assert!(matches!(result, Err(Status::UnsupportedAlgorithm)));
    }

    #[test]
    fn test_hpke_open_success() {
        let hpke_algo = HpkeAlgorithm {
            kem: KemAlgorithm::DhkemX25519HkdfSha256 as i32,
            kdf: KdfAlgorithm::HkdfSha256 as i32,
            aead: AeadAlgorithm::Aes256Gcm as i32,
        };

        let kem_algo = KemAlgorithm::DhkemX25519HkdfSha256;

        let (pk_r, sk_r) = generate_keypair(kem_algo).expect("HPKE generation failed");

        let pt = b"hello world";
        let aad = b"additional data";
        let info = b"";

        let hpke_kem = hpke::Kem::X25519HkdfSha256;
        let hpke_kdf = hpke::Kdf::HkdfSha256;
        let hpke_aead = hpke::Aead::Aes256Gcm;
        let params = hpke::Params::new(hpke_kem, hpke_kdf, hpke_aead);

        let (mut sender_ctx, enc) = hpke::SenderContext::new(&params, pk_r.as_bytes(), info)
            .expect("HPKE setup sender failed");
        let ciphertext = sender_ctx.seal(pt, aad);

        let decrypted =
            hpke_open(&sk_r, &enc, &ciphertext, aad, &hpke_algo).expect("Decryption failed");

        assert_eq!(decrypted.as_slice(), pt);
    }

    #[test]
    fn test_hpke_open_failure() {
        let hpke_algo = HpkeAlgorithm {
            kem: KemAlgorithm::DhkemX25519HkdfSha256 as i32,
            kdf: KdfAlgorithm::HkdfSha256 as i32,
            aead: AeadAlgorithm::Aes256Gcm as i32,
        };

        let kem_algo = KemAlgorithm::DhkemX25519HkdfSha256;

        let (pk_r, sk_r) = generate_keypair(kem_algo).expect("HPKE generation failed");

        let pt = b"hello world";
        let aad = b"additional data";
        let info = b"";

        let hpke_kem = hpke::Kem::X25519HkdfSha256;
        let hpke_kdf = hpke::Kdf::HkdfSha256;
        let hpke_aead = hpke::Aead::Aes256Gcm;
        let params = hpke::Params::new(hpke_kem, hpke_kdf, hpke_aead);

        let (mut sender_ctx, enc) = hpke::SenderContext::new(&params, pk_r.as_bytes(), info)
            .expect("HPKE setup sender failed");
        let mut ciphertext = sender_ctx.seal(pt, aad);

        // Tamper with ciphertext
        if let Some(byte) = ciphertext.get_mut(0) {
            *byte ^= 1;
        }

        let result = hpke_open(&sk_r, &enc, &ciphertext, aad, &hpke_algo);
        assert!(matches!(result, Err(Status::DecryptionFailure)));
    }

    #[test]
    fn test_hpke_bad_aad() {
        let hpke_algo = HpkeAlgorithm {
            kem: KemAlgorithm::DhkemX25519HkdfSha256 as i32,
            kdf: KdfAlgorithm::HkdfSha256 as i32,
            aead: AeadAlgorithm::Aes256Gcm as i32,
        };

        let kem_algo = KemAlgorithm::DhkemX25519HkdfSha256;

        let (pk_r, sk_r) = generate_keypair(kem_algo).expect("HPKE generation failed");

        let pt = b"hello world";
        let aad = b"foo";
        let info = b"";

        let hpke_kem = hpke::Kem::X25519HkdfSha256;
        let hpke_kdf = hpke::Kdf::HkdfSha256;
        let hpke_aead = hpke::Aead::Aes256Gcm;
        let params = hpke::Params::new(hpke_kem, hpke_kdf, hpke_aead);

        let (mut sender_ctx, enc) = hpke::SenderContext::new(&params, pk_r.as_bytes(), info)
            .expect("HPKE setup sender failed");
        let ciphertext = sender_ctx.seal(pt, aad);

        // Tamper with aad
        let tampered_aad = b"bar";

        let result = hpke_open(&sk_r, &enc, &ciphertext, tampered_aad, &hpke_algo);
        assert!(matches!(result, Err(Status::DecryptionFailure)));
    }

    #[test]
    fn test_hpke_seal_success() {
        let hpke_algo = HpkeAlgorithm {
            kem: KemAlgorithm::DhkemX25519HkdfSha256 as i32,
            kdf: KdfAlgorithm::HkdfSha256 as i32,
            aead: AeadAlgorithm::Aes256Gcm as i32,
        };
        let kem_algo = KemAlgorithm::DhkemX25519HkdfSha256;

        let (pk_r, sk_r) = generate_keypair(kem_algo).expect("HPKE generation failed");

        let pt = SecretBox::new(b"hello world".to_vec());
        let aad = b"additional data";

        // Seal
        let (enc, ciphertext) = hpke_seal(&pk_r, &pt, aad, &hpke_algo).expect("HPKE seal failed");

        // Decrypt to verify
        let decrypted =
            hpke_open(&sk_r, &enc, &ciphertext, aad, &hpke_algo).expect("Decryption failed");
        assert_eq!(decrypted.as_slice(), pt.as_slice());
    }

    #[test]
    fn test_generate_kem_success() {
        let algo = KemAlgorithm::DhkemX25519HkdfSha256;
        let (pub_key, _priv_key) = generate_keypair(algo).expect("KEM generation failed");
        assert_eq!(pub_key.as_bytes().len(), 32);
    }

    #[test]
    fn test_generate_hpke_success() {
        let algo = KemAlgorithm::DhkemX25519HkdfSha256;

        let (pub_key, _priv_key) = generate_keypair(algo).expect("HPKE generation failed");
        assert_eq!(pub_key.as_bytes().len(), 32);
    }

    #[test]
    fn test_generate_hpke_unsupported() {
        let algo = KemAlgorithm::Unspecified;

        let result = generate_keypair(algo);
        assert!(matches!(result, Err(Status::UnsupportedAlgorithm)));
    }

    #[test]
    fn test_public_key_from_bytes() {
        let x25519_pk =
            PublicKey::from_bytes(KemAlgorithm::DhkemX25519HkdfSha256, vec![1u8; 32]).unwrap();
        assert!(matches!(x25519_pk, PublicKey::X25519(_)));
        assert_eq!(x25519_pk.as_bytes().len(), 32);

        let xwing_pk =
            PublicKey::from_bytes(KemAlgorithm::Mlkem768X25519, vec![2u8; 1216]).unwrap();
        assert!(matches!(xwing_pk, PublicKey::XWing(_)));
        assert_eq!(xwing_pk.as_bytes().len(), 1216);

        // Wrong lengths return InvalidArgument; unspecified returns UnsupportedAlgorithm.
        assert!(matches!(
            PublicKey::from_bytes(KemAlgorithm::DhkemX25519HkdfSha256, vec![0u8; 1216]),
            Err(Status::InvalidArgument)
        ));
        assert!(matches!(
            PublicKey::from_bytes(KemAlgorithm::Mlkem768X25519, vec![0u8; 32]),
            Err(Status::InvalidArgument)
        ));
        assert!(matches!(
            PublicKey::from_bytes(KemAlgorithm::Unspecified, vec![0u8; 32]),
            Err(Status::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn test_private_key_from_secret() {
        // Both algorithms use 32-byte secrets; the KEM argument disambiguates them.
        let x25519_sk = PrivateKey::from_secret(
            KemAlgorithm::DhkemX25519HkdfSha256,
            SecretBox::new(vec![1u8; 32]),
        )
        .unwrap();
        assert!(matches!(x25519_sk, PrivateKey::X25519(_)));

        let xwing_sk =
            PrivateKey::from_secret(KemAlgorithm::Mlkem768X25519, SecretBox::new(vec![2u8; 32]))
                .unwrap();
        assert!(matches!(xwing_sk, PrivateKey::XWing(_)));

        assert!(matches!(
            PrivateKey::from_secret(
                KemAlgorithm::DhkemX25519HkdfSha256,
                SecretBox::new(vec![0u8; 31])
            ),
            Err(Status::InvalidKey)
        ));
        assert!(matches!(
            PrivateKey::from_secret(KemAlgorithm::Mlkem768X25519, SecretBox::new(vec![0u8; 31])),
            Err(Status::InvalidKey)
        ));
        assert!(matches!(
            PrivateKey::from_secret(KemAlgorithm::Unspecified, SecretBox::new(vec![0u8; 32])),
            Err(Status::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn test_xwing_crypto_wrappers_roundtrip() {
        let hpke_algo = HpkeAlgorithm {
            kem: KemAlgorithm::Mlkem768X25519 as i32,
            kdf: KdfAlgorithm::HkdfSha256 as i32,
            aead: AeadAlgorithm::Aes256Gcm as i32,
        };
        let (pk, sk) = generate_keypair(KemAlgorithm::Mlkem768X25519).expect("keygen failed");
        assert_eq!(pk.as_bytes().len(), 1216);

        let (sender_ss, enc) = encap(&pk).expect("encap failed");
        assert_eq!(enc.len(), 1120);
        let receiver_ss = decaps(&sk, &enc).expect("decaps failed");
        assert_eq!(receiver_ss.as_slice(), sender_ss.as_slice());

        let aad = b"wrapper-aad";
        let (seal_enc, ct) = hpke_seal(&pk, &receiver_ss, aad, &hpke_algo).expect("seal failed");
        assert_eq!(seal_enc.len(), 1120);
        let opened = hpke_open(&sk, &seal_enc, &ct, aad, &hpke_algo).expect("open failed");
        assert_eq!(opened.as_slice(), sender_ss.as_slice());
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;
    use std::format as dbg_format;

    #[test]
    fn test_private_key_redaction() {
        for kem_algo in [
            KemAlgorithm::DhkemX25519HkdfSha256,
            KemAlgorithm::Mlkem768X25519,
        ] {
            let (_pk, sk) = generate_keypair(kem_algo).expect("KEM generation failed");
            let debug_str = dbg_format!("{:?}", sk);
            assert!(debug_str.contains("[REDACTED]"));
        }
    }
}
