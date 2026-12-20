//! ML-KEM Key Generation -- FIPS 203 Algorithm 16 (ML-KEM.KeyGen_internal)
//!
//! Generates an encapsulation key (public key) and decapsulation key (secret key).
//!
//! The key generation process:
//! 1. Generate (or accept) 64 bytes of randomness: d (32 bytes) || z (32 bytes)
//! 2. Run K-PKE.KeyGen(d) to produce the internal PKE keypair (ek_pke, dk_pke)
//! 3. Construct the ML-KEM decapsulation key as: dk_pke || ek || H(ek) || z
//!    - dk_pke: the serialized secret vector s_hat (in NTT form)
//!    - ek: the public encapsulation key (t_hat || rho)
//!    - H(ek): SHA3-256 hash of ek, used during decapsulation
//!    - z: implicit rejection randomness, used to derive a pseudorandom
//!      shared secret when ciphertext validation fails (CCA security)

use crate::ml_kem::MlKemKeyPair;
use crate::ml_kem::params::MlKemParams;
use crate::primitives::polynomial::{Poly, PolyMat, PolyVec};
use crate::primitives::random::random_bytes;
use crate::primitives::sha3::{g, h};
use wasm_bindgen::JsError;
use zeroize::{Zeroize, Zeroizing};

/// ML-KEM key generation -- FIPS 203 Algorithm 16 (ML-KEM.KeyGen_internal).
///
/// Generates an encapsulation key (ek) and decapsulation key (dk).
///
/// # Arguments
/// * `seed` - Optional 64-byte seed for deterministic key generation (for testing).
///            The first 32 bytes are `d` (used by K-PKE.KeyGen), and the last 32
///            bytes are `z` (implicit rejection randomness).
/// * `params` - The ML-KEM parameter set to use
///
/// # Returns
/// A key pair containing the encapsulation key and decapsulation key
pub fn ml_kem_keygen<const K: usize>(
    seed: Option<&[u8]>,
    params: &MlKemParams,
) -> Result<MlKemKeyPair, JsError> {
    // Get or generate the 64-byte seed (d || z)
    let mut d_z = [0u8; 64];
    match seed {
        Some(s) if s.len() >= 64 => {
            d_z.copy_from_slice(&s[..64]);
        }
        Some(s) => {
            d_z.zeroize();
            return Err(JsError::new(&format!(
                "Seed must be at least 64 bytes, got {}",
                s.len()
            )));
        }
        None => {
            if random_bytes(&mut d_z).is_err() {
                d_z.zeroize();
                return Err(JsError::new("Failed to generate random bytes"));
            }
        }
    }

    let result = derive_keypair::<K>(&d_z, params, SeedMapping::Fips203);
    d_z.zeroize();
    result
}

/// Recover an existing version 1.0.0 key using the old untagged G(d).
#[cfg(feature = "legacy")]
pub(super) fn ml_kem_keygen_legacy<const K: usize>(
    seed: &[u8],
    params: &MlKemParams,
) -> Result<MlKemKeyPair, JsError> {
    let seed = seed.try_into().map_err(|_| JsError::new("Expected a 64-byte recovery seed"))?;
    derive_keypair::<K>(seed, params, SeedMapping::LegacyV1)
}

enum SeedMapping {
    Fips203,
    #[cfg(feature = "legacy")]
    LegacyV1,
}

fn derive_keypair<const K: usize>(
    seed: &[u8; 64],
    params: &MlKemParams,
    mapping: SeedMapping,
) -> Result<MlKemKeyPair, JsError> {
    let (d, z) = seed.split_at(32);
    let (ek, mut dk_pke) = k_pke_keygen::<K>(d, params, mapping)?;
    // Construct dk = dk_pke || ek || H(ek) || z.
    let mut dk = Vec::with_capacity(params.dk_bytes);
    dk.extend_from_slice(&dk_pke);
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&h(&ek));
    dk.extend_from_slice(z);
    dk_pke.zeroize();
    Ok(MlKemKeyPair { ek, dk })
}

/// K-PKE Key Generation -- FIPS 203 Algorithm 13 (K-PKE.KeyGen).
///
/// G(d || k) derives rho for the matrix A and sigma for the secret and error.
/// The recovery-only entry point supplies d without the dimension byte.
///
/// The to_mont() call after mul_vec cancels the R^{-1} factor from basemul
/// so that A * s and e have the same Montgomery scaling.
fn k_pke_keygen<const K: usize>(
    d: &[u8],
    params: &MlKemParams,
    mapping: SeedMapping,
) -> Result<(Vec<u8>, Vec<u8>), JsError> {
    let mut g_output = match mapping {
        SeedMapping::Fips203 => {
            let mut tagged = Zeroizing::new([0u8; 33]);
            tagged[..32].copy_from_slice(d);
            tagged[32] = K as u8;
            g(tagged.as_ref())
        }
        #[cfg(feature = "legacy")]
        SeedMapping::LegacyV1 => g(d),
    };
    let rho = &g_output[..32];
    let sigma = &g_output[32..64];

    // Sample matrix A from rho (in NTT form)
    let a_hat = PolyMat::sample_uniform(rho, K, false);

    // Sample secret vector s
    let mut s = PolyVec::new(K);
    for i in 0..K {
        s.polys[i] = Poly::sample_cbd(sigma, i as u8, params.eta1);
    }

    // Sample error vector e
    let mut e = PolyVec::new(K);
    for i in 0..K {
        e.polys[i] = Poly::sample_cbd(sigma, (K + i) as u8, params.eta1);
    }

    // Convert s to NTT form
    let mut s_hat = s.clone();
    s_hat.to_ntt();

    // Convert e to NTT form
    let mut e_hat = e.clone();
    e_hat.to_ntt();

    // Compute t = A * s + e (in NTT form)
    // mul_vec uses basemul which introduces R^{-1}; to_mont cancels it
    let mut t_hat = a_hat.mul_vec(&s_hat);
    t_hat.to_mont();
    t_hat = t_hat.add(&e_hat);
    t_hat.reduce();

    // Encode public key: t || rho
    let mut ek_pke = t_hat.to_bytes();
    ek_pke.extend_from_slice(rho);

    // Barrett reduction in the NTT may leave q for a zero residue. FIPS 203
    // ByteEncode_12 requires 0. Recovery preserves the exact v1.0.0 encoding.
    if matches!(mapping, SeedMapping::Fips203) {
        s_hat.reduce();
    }
    let dk_pke = s_hat.to_bytes();

    g_output.zeroize();

    Ok((ek_pke, dk_pke))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml_kem::params::{
        ML_KEM_512, ML_KEM_768, ML_KEM_1024, MLKEM512_K, MLKEM768_K, MLKEM1024_K,
    };
    use crate::primitives::sha3::h;

    #[test]
    fn test_keygen_mlkem512() {
        let keypair = ml_kem_keygen::<MLKEM512_K>(None, &ML_KEM_512).unwrap();
        assert_eq!(keypair.ek.len(), ML_KEM_512.ek_bytes);
        assert_eq!(keypair.dk.len(), ML_KEM_512.dk_bytes);
    }

    #[test]
    fn test_keygen_mlkem768() {
        let keypair = ml_kem_keygen::<MLKEM768_K>(None, &ML_KEM_768).unwrap();
        assert_eq!(keypair.ek.len(), ML_KEM_768.ek_bytes);
        assert_eq!(keypair.dk.len(), ML_KEM_768.dk_bytes);
    }

    #[test]
    fn test_keygen_mlkem1024() {
        let keypair = ml_kem_keygen::<MLKEM1024_K>(None, &ML_KEM_1024).unwrap();
        assert_eq!(keypair.ek.len(), ML_KEM_1024.ek_bytes);
        assert_eq!(keypair.dk.len(), ML_KEM_1024.dk_bytes);
    }

    #[test]
    fn test_deterministic_keygen() {
        let seed = [0x42u8; 64];
        let keypair1 = ml_kem_keygen::<MLKEM768_K>(Some(&seed), &ML_KEM_768).unwrap();
        let keypair2 = ml_kem_keygen::<MLKEM768_K>(Some(&seed), &ML_KEM_768).unwrap();
        assert_eq!(keypair1.ek, keypair2.ek);
        assert_eq!(keypair1.dk, keypair2.dk);
    }

    #[test]
    fn test_different_seeds_different_keys() {
        let seed1 = [0x42u8; 64];
        let seed2 = [0x43u8; 64];
        let keypair1 = ml_kem_keygen::<MLKEM768_K>(Some(&seed1), &ML_KEM_768).unwrap();
        let keypair2 = ml_kem_keygen::<MLKEM768_K>(Some(&seed2), &ML_KEM_768).unwrap();
        assert_ne!(keypair1.ek, keypair2.ek);
        assert_ne!(keypair1.dk, keypair2.dk);
    }

    #[test]
    #[should_panic]
    fn test_keygen_seed_too_short() {
        // A 32-byte seed should be rejected (need at least 64)
        // JsError::new panics on non-wasm targets, so we expect a panic
        let short_seed = [0x42u8; 32];
        let _ = ml_kem_keygen::<MLKEM768_K>(Some(&short_seed), &ML_KEM_768);
    }

    #[test]
    fn test_keygen_dk_structure() {
        // Verify dk = dk_pke || ek || H(ek) || z
        let seed = [0x55u8; 64];
        let z = &seed[32..64];
        let keypair = ml_kem_keygen::<MLKEM768_K>(Some(&seed), &ML_KEM_768).unwrap();

        let dk = &keypair.dk;
        let ek = &keypair.ek;
        let k = MLKEM768_K;

        let dk_pke_len = 384 * k;
        let ek_len = ML_KEM_768.ek_bytes;

        // Verify total length
        assert_eq!(dk.len(), dk_pke_len + ek_len + 32 + 32);

        // Verify ek is embedded in dk
        let ek_in_dk = &dk[dk_pke_len..dk_pke_len + ek_len];
        assert_eq!(ek_in_dk, ek.as_slice(), "ek should be embedded in dk");

        // Verify H(ek) is correct
        let h_ek_in_dk = &dk[dk_pke_len + ek_len..dk_pke_len + ek_len + 32];
        let computed_h_ek = h(ek);
        assert_eq!(h_ek_in_dk, &computed_h_ek, "H(ek) mismatch in dk");

        // Verify z is at the end
        let z_in_dk = &dk[dk_pke_len + ek_len + 32..];
        assert_eq!(z_in_dk, z, "z mismatch in dk");
    }

    #[test]
    fn test_keygen_ek_has_rho() {
        // Verify last 32 bytes of ek match rho (derived from G(d || k)).
        let seed = [0x77u8; 64];
        let d = &seed[..32];
        let keypair = ml_kem_keygen::<MLKEM768_K>(Some(&seed), &ML_KEM_768).unwrap();

        let g_output = g(&[d, &[MLKEM768_K as u8]].concat());
        let rho = &g_output[..32];

        // Last 32 bytes of ek should be rho
        let ek_rho = &keypair.ek[keypair.ek.len() - 32..];
        assert_eq!(ek_rho, rho, "Last 32 bytes of ek should be rho");

        #[cfg(feature = "legacy")]
        {
            let legacy = ml_kem_keygen_legacy::<MLKEM768_K>(&seed, &ML_KEM_768).unwrap();
            assert_eq!(&legacy.ek[legacy.ek.len() - 32..], &g(d)[..32]);
            assert_ne!(legacy.ek, keypair.ek);
        }
    }
}
