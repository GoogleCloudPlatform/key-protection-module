//! Safe wrapper around BoringSSL's generic `EVP_KEM` C API for X-Wing.
//!
//! `bssl-crypto` exposes X-Wing only via HPKE (`hpke::Kem::XWing`), whereas KPS
//! needs standalone KEM decapsulation for the proxy-facing hop. All `unsafe`
//! calls into `bssl_sys` are isolated to this module.

// TODO: Remove the `allow(dead_code)` attributes in this file once `crypto/xwing.rs`
// calls `evp_kem` from production code.
#![cfg_attr(not(test), allow(dead_code))]

use crate::crypto::Status;
use crate::crypto::secret_box::SecretBox;
use std::ptr::NonNull;

pub(crate) const XWING_PUBLIC_KEY_LEN: usize = 1216;
pub(crate) const XWING_CIPHERTEXT_LEN: usize = 1120;
pub(crate) const XWING_SEED_LEN: usize = 32;
pub(crate) const XWING_SHARED_SECRET_LEN: usize = 32;

#[cfg(test)]
const XWING_ENTROPY_LEN: usize = 64;

/// RAII guard for a BoringSSL `EVP_PKEY`.
///
/// Frees the key immediately on drop, allowing BoringSSL to wipe the
/// expanded X-Wing key material from memory.
///
/// # Safety invariant
/// `self.0` is a uniquely owned, non-null, BoringSSL-allocated X-Wing `EVP_PKEY`.
struct EvpPkey(NonNull<bssl_sys::EVP_PKEY>);

impl EvpPkey {
    fn from_private_seed(seed: &[u8]) -> Result<Self, Status> {
        if seed.len() != XWING_SEED_LEN {
            return Err(Status::InvalidArgument);
        }
        // SAFETY: `EVP_pkey_xwing()` returns a static `EVP_PKEY_ALG` pointer;
        // `seed` is a valid non-empty slice of length `XWING_SEED_LEN`.
        let pkey = unsafe {
            bssl_sys::EVP_PKEY_from_private_seed(
                bssl_sys::EVP_pkey_xwing(),
                seed.as_ptr(),
                seed.len(),
            )
        };
        NonNull::new(pkey).map(Self).ok_or(Status::CryptoError)
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn from_raw_public_key(public_key: &[u8]) -> Result<Self, Status> {
        if public_key.len() != XWING_PUBLIC_KEY_LEN {
            return Err(Status::InvalidKey);
        }
        // SAFETY: `EVP_pkey_xwing()` returns a static `EVP_PKEY_ALG` pointer;
        // `public_key` is a valid slice of length `XWING_PUBLIC_KEY_LEN`.
        let pkey = unsafe {
            bssl_sys::EVP_PKEY_from_raw_public_key(
                bssl_sys::EVP_pkey_xwing(),
                public_key.as_ptr(),
                public_key.len(),
            )
        };
        NonNull::new(pkey).map(Self).ok_or(Status::InvalidKey)
    }

    #[cfg(test)]
    fn raw_public_key(&self) -> Result<Vec<u8>, Status> {
        let mut out = vec![0u8; XWING_PUBLIC_KEY_LEN];
        let mut out_len = out.len();
        // SAFETY: `self.0` is a valid `EVP_PKEY`, and `out` has capacity `out_len`.
        let rc = unsafe {
            bssl_sys::EVP_PKEY_get_raw_public_key(self.0.as_ptr(), out.as_mut_ptr(), &mut out_len)
        };
        if rc != 1 || out_len != XWING_PUBLIC_KEY_LEN {
            return Err(Status::CryptoError);
        }
        Ok(out)
    }
}

impl Drop for EvpPkey {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by BoringSSL and is exclusively owned by `self`.
        unsafe {
            bssl_sys::EVP_PKEY_free(self.0.as_ptr());
        }
    }
}

/// Decapsulates an X-Wing ciphertext using a 32-byte private seed.
pub(super) fn decap(seed: &[u8], ciphertext: &[u8]) -> Result<SecretBox, Status> {
    if ciphertext.len() != XWING_CIPHERTEXT_LEN {
        return Err(Status::DecapsulationFailure);
    }
    let pkey = EvpPkey::from_private_seed(seed)?;
    let mut shared_secret = SecretBox::new(vec![0u8; XWING_SHARED_SECRET_LEN]);
    let secret = shared_secret.as_mut_slice();

    // SAFETY: `EVP_kem_xwing()` returns a static `EVP_KEM` pointer.
    // Buffer lengths match `EVP_KEM_secret_len` (32) and `EVP_KEM_ciphertext_len` (1120),
    // and `pkey.0` is a valid X-Wing private key freed on return.
    let rc = unsafe {
        bssl_sys::EVP_KEM_decap(
            bssl_sys::EVP_kem_xwing(),
            secret.as_mut_ptr(),
            secret.len(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            pkey.0.as_ptr(),
        )
    };
    if rc != 1 {
        return Err(Status::DecapsulationFailure);
    }
    Ok(shared_secret)
}

/// Encapsulates a shared secret to an X-Wing public key (test-only).
#[cfg(any(test, feature = "test-utils"))]
pub(super) fn encap(public_key: &[u8]) -> Result<(SecretBox, Vec<u8>), Status> {
    let peer_key = EvpPkey::from_raw_public_key(public_key)?;
    let mut ciphertext = vec![0u8; XWING_CIPHERTEXT_LEN];
    let mut shared_secret = SecretBox::new(vec![0u8; XWING_SHARED_SECRET_LEN]);
    let secret = shared_secret.as_mut_slice();

    // SAFETY: `EVP_kem_xwing()` returns a static `EVP_KEM` pointer.
    // Output buffer lengths match `EVP_KEM_ciphertext_len` (1120) and `EVP_KEM_secret_len` (32),
    // and `peer_key.0` is a valid X-Wing public key.
    let rc = unsafe {
        bssl_sys::EVP_KEM_encap(
            bssl_sys::EVP_kem_xwing(),
            ciphertext.as_mut_ptr(),
            ciphertext.len(),
            secret.as_mut_ptr(),
            secret.len(),
            peer_key.0.as_ptr(),
        )
    };
    if rc != 1 {
        return Err(Status::InvalidKey);
    }
    Ok((shared_secret, ciphertext))
}

/// Deterministically encapsulates using caller-provided 64-byte entropy (KAT tests only).
#[cfg(test)]
fn encap_with_entropy(public_key: &[u8], entropy: &[u8]) -> Result<(SecretBox, Vec<u8>), Status> {
    if entropy.len() != XWING_ENTROPY_LEN {
        return Err(Status::InvalidArgument);
    }
    let peer_key = EvpPkey::from_raw_public_key(public_key)?;
    let mut ciphertext = vec![0u8; XWING_CIPHERTEXT_LEN];
    let mut shared_secret = SecretBox::new(vec![0u8; XWING_SHARED_SECRET_LEN]);
    let secret = shared_secret.as_mut_slice();

    // SAFETY: Buffer lengths match BoringSSL's X-Wing ciphertext, secret, and test-entropy sizes.
    let rc = unsafe {
        bssl_sys::EVP_KEM_encap_external_entropy_for_testing(
            bssl_sys::EVP_kem_xwing(),
            ciphertext.as_mut_ptr(),
            ciphertext.len(),
            secret.as_mut_ptr(),
            secret.len(),
            peer_key.0.as_ptr(),
            entropy.as_ptr(),
            entropy.len(),
        )
    };
    if rc != 1 {
        return Err(Status::InvalidKey);
    }
    Ok((shared_secret, ciphertext))
}

/// Derives the raw 1216-byte X-Wing public key from a 32-byte private seed (KAT tests only).
#[cfg(test)]
fn public_key_from_seed(seed: &[u8]) -> Result<Vec<u8>, Status> {
    EvpPkey::from_private_seed(seed)?.raw_public_key()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bssl_crypto::hpke;

    #[test]
    fn test_evp_kem_xwing_constants_match_boringssl() {
        // SAFETY: `EVP_kem_xwing()` returns a valid pointer to a static `EVP_KEM`, and the
        // length getters only read from it.
        unsafe {
            let kem = bssl_sys::EVP_kem_xwing();
            assert_eq!(bssl_sys::EVP_KEM_ciphertext_len(kem), XWING_CIPHERTEXT_LEN);
            assert_eq!(bssl_sys::EVP_KEM_secret_len(kem), XWING_SHARED_SECRET_LEN);
            assert_eq!(
                bssl_sys::EVP_KEM_entropy_len_for_testing(kem),
                XWING_ENTROPY_LEN
            );
        }
    }

    #[test]
    fn test_evp_kem_xwing_kat_vector() {
        // Test vector X-Wing-1 from draft-connolly-cfrg-xwing-kem-06 Appendix C
        // (matching BoringSSL crypto/evp/test/xwing_tests.txt).
        let seed_hex = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26";
        let expected_pk_hex = concat!(
            "e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5",
            "b19cfc3da5fa1a92c49f25513e0fd30d6b1611c9ab9635d7086727a4b7d21d34",
            "244e66969cf15b3b2a785329f61b096b277ea037383479a6b556de7231fe4b7f",
            "a9c9ac24c0699a0018a5253401bacfa905ca816573e56a2d2e067e9b7287533b",
            "a13a937dedb31fa44baced40769923610034ae31e619a170245199b3c5c39864",
            "859fe1b4c9717a07c30495bdfb98a0a002ccf56c1286cef5041dede3c44cf16b",
            "f562c7448518026b3d8b9940680abd38a1575fd27b58da063bfac32c39c30869",
            "374c05c1aeb1898b6b303cc68be455346ee0af699636224a148ca2aea1046311",
            "1c709f69b69c70ce8538746698c4c60a9aef0030c7924ceec42a5d36816f545e",
            "ae13293460b3acb37ea0e13d70e4aa78686da398a8397c08eaf96882113fe4f7",
            "bad4da40b0501e1c753efe73053c87014e8661c33099afe8bede414a5b1aa27d",
            "8392b3e131e9a70c1055878240cad0f40d5fe3cdf85236ead97e2a97448363b2",
            "808caafd516cd25052c5c362543c2517e4acd0e60ec07163009b6425fc32277a",
            "cee71c24bab53ed9f29e74c66a0a3564955998d76b96a9a8b50d1635a4d7a67e",
            "b42df5644d330457293a8042f53cc7a69288f17ed55827e82b28e82665a86a14",
            "fbd96645eca8172c044f83bc0d8c0b4c8626985631ca87af829068f1358963cb",
            "333664ca482763ba3b3bb208577f9ba6ac62c25f76592743b64be519317714cb",
            "4102cb7b2f9a25b2b4f0615de31decd9ca55026d6da0b65111b16fe52feed8a4",
            "87e144462a6dba93728f500b6ffc49e515569ef25fed17aff520507368253525",
            "860f58be3be61c964604a6ac814e6935596402a520a4670b3d284318866593d1",
            "5a4bb01c35e3e587ee0c67d2880d6f2407fb7a70712b838deb96c5d7bf2b44bc",
            "f6038ccbe33fbcf51a54a584fe90083c91c7a6d43d4fb15f48c60c2fd66e0a8a",
            "ad4ad64e5c42bb8877c0ebec2b5e387c8a988fdc23beb9e16c8757781e0a1499",
            "c61e138c21f216c29d076979871caa6942bafc090544bee99b54b16cb9a9a364",
            "d6246d9f42cce53c66b59c45c8f9ae9299a75d15180c3c952151a91b7a107724",
            "29dc4cbae6fcc622fa8018c63439f890630b9928db6bb7f9438ae4065ed34d73",
            "d486f3f52f90f0807dc88dfdd8c728e954f1ac35c06c000ce41a0582580e3bb5",
            "7b672972890ac5e7988e7850657116f1b57d0809aaedec0bede1ae148148311c",
            "6f7e317346e5189fb8cd635b986f8c0bdd27641c584b778b3a911a80be1c9692",
            "ab8e1bbb12839573cce19df183b45835bbb55052f9fc66a1678ef2a36dea7841",
            "1e6c8d60501b4e60592d13698a943b509185db912e2ea10be06171236b327c71",
            "716094c964a68b03377f513a05bcd99c1f346583bb052977a10a12adfc758034",
            "e5617da4c1276585e5774e1f3b9978b09d0e9c44d3bc86151c43aad185712717",
            "340223ac381d21150a04294e97bb13bbda21b5a182b6da969e19a7fd072737fa",
            "8e880a53c2428e3d049b7d2197405296ddb361912a7bcf4827ced611d0c7a7da",
            "104dde4322095339f64a61d5bb108ff0bf4d780cae509fb22c256914193ff734",
            "9042581237d522828824ee3bdfd07fb03f1f942d2ea179fe722f06cc03de5b69",
            "859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534",
        );
        let entropy_hex = concat!(
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
            "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
        );
        let expected_ct_hex = concat!(
            "b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a",
            "273f8f96e7826cd5375a283d7da885304c5de0516a0f0654243dc5b97f8bfeb8",
            "31f68251219aabdd723bc6512041acbaef8af44265524942b902e68ffd23221c",
            "da70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd",
            "2bb8cc31ce2ba0de364f52b8ed38c79d719715963a5dd3842d8e8b43ab704e47",
            "59b5327bf027c63c8fa857c4908d5a8a7b88ac7f2be394d93c3706ddd4e698cc",
            "6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b699046f5a01ca",
            "a0a1a55516300b40d2048c77cc73afba79afeea9d2c0118bdf2adb8870dc328c",
            "5516cc45b1a2058141039e2c90a110a9e16b318dfb53bd49a126d6b73f215787",
            "517b8917cc01cabd107d06859854ee8b4f9861c226d3764c87339ab16c3667d2",
            "f49384e55456dd40414b70a6af841585f4c90c68725d57704ee8ee7ce6e2f9be",
            "582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f8",
            "9bc5e5442f51f9a5937b102ba3beaebf6e1c58380a4a5fedce4a4e5026f88f52",
            "8f59ffd2db41752b3a3d90efabe463899b7d40870c530c8841e8712b733668ed",
            "033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b84",
            "1bc2587c57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf75",
            "1549f2277db277e8a55a9a5106b23a0206b4721fa9b3048552c5bd5b594d6e24",
            "7f38c18c591aea7f56249c72ce7b117afcc3a8621582f9cf71787e183dee0936",
            "7976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b5351753734",
            "61b776002d799cbad62860be70573ecbe13b246e0da7e93a52168e0fb6a9756b",
            "895ef7f0147a0dc81bfa644b088a9228160c0f9acf1379a2941cd28c06ebc80e",
            "44e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb8868522",
            "0f4da9118112e07041fcc24d5564a99fdbde28869fe0722387d7a9a4d16e1cc8",
            "555917e09944aa5ebaaaec2cf62693afad42a3f518fce67d273cc6c9fb5472b3",
            "80e8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe62d00e4c790d965d7",
            "a03a3c0b4222ba8c2a9a16e2ac658f572ae0e746eafc4feba023576f08942278",
            "a041fb82a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b3",
            "5fbca7eca97b2132e7cb6bc465375146b7dceac969308ac0c2ac89e7863eb894",
            "3015b24314cafb9c7c0e85fe543d56658c213632599efabfc1ec49dd8c88547b",
            "b2cc40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b",
            "1d2bcb4baaf21cc7fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4",
            "af62127e7dae86c3c25a2f696ac8b589dec71d595bfbe94b5ed4bc07d800b330",
            "796fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd50",
            "7adf3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600d",
            "e56f17576740ce2a32fc5145030145cfb97e63e0e41d354274a079d3e6fb2e15",
        );
        let expected_ss_hex = "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384";

        let seed = hex::decode(seed_hex).unwrap();
        let expected_pk = hex::decode(expected_pk_hex).unwrap();
        let entropy = hex::decode(entropy_hex).unwrap();
        let expected_ct = hex::decode(expected_ct_hex).unwrap();
        let expected_ss = hex::decode(expected_ss_hex).unwrap();

        let derived_pk = public_key_from_seed(&seed).expect("derive public key failed");
        assert_eq!(derived_pk, expected_pk);

        let (encap_ss, ct) = encap_with_entropy(&derived_pk, &entropy).expect("KAT encap failed");
        assert_eq!(ct, expected_ct);
        assert_eq!(encap_ss.as_slice(), expected_ss.as_slice());

        let decap_ss = decap(&seed, &ct).expect("KAT decap failed");
        assert_eq!(decap_ss.as_slice(), expected_ss.as_slice());
    }

    #[test]
    fn test_evp_kem_xwing_roundtrip_and_edge_cases() {
        let (pk, sk) = hpke::Kem::XWing.generate_keypair();
        assert_eq!(pk.len(), XWING_PUBLIC_KEY_LEN);
        assert_eq!(sk.len(), XWING_SEED_LEN);

        // Normal round-trip.
        let (sender_ss, ct) = encap(&pk).expect("encap failed");
        assert_eq!(ct.len(), XWING_CIPHERTEXT_LEN);
        let receiver_ss = decap(&sk, &ct).expect("decap failed");
        assert_eq!(receiver_ss.as_slice(), sender_ss.as_slice());

        // Wrong-length seed and ciphertext.
        assert!(matches!(
            decap(&[0u8; 31], &ct),
            Err(Status::InvalidArgument)
        ));
        for len in [0, 32, XWING_CIPHERTEXT_LEN - 1, XWING_CIPHERTEXT_LEN + 1] {
            assert!(matches!(
                decap(&sk, &vec![0u8; len]),
                Err(Status::DecapsulationFailure)
            ));
        }

        // Corrupted ML-KEM half -> implicit rejection (Ok with different shared secret).
        let mut corrupted_mlkem = ct.clone();
        corrupted_mlkem[0] ^= 0xFF;
        let rejected_ss = decap(&sk, &corrupted_mlkem)
            .expect("corrupted ML-KEM ciphertext must implicitly reject rather than error");
        assert_ne!(rejected_ss.as_slice(), sender_ss.as_slice());

        // Low-order X25519 share -> DecapsulationFailure.
        let mut zero_x25519 = ct;
        zero_x25519[1088..1120].fill(0);
        assert!(matches!(
            decap(&sk, &zero_x25519),
            Err(Status::DecapsulationFailure)
        ));

        // Wrong-length and malformed public keys -> InvalidKey.
        assert!(matches!(encap(&[0u8; 32]), Err(Status::InvalidKey)));
        assert!(matches!(
            encap(&[0xFFu8; XWING_PUBLIC_KEY_LEN]),
            Err(Status::InvalidKey)
        ));
    }
}
