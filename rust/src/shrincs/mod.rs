//! Experimental SHRINCS, BIP 363 draft 0.2.0 (SHRINCS/bips @ 0e04c857).
//! Signatures are always stateless. Verification accepts both draft encodings.
//! Stateful signing needs rollback-resistant persistent storage outside WASM.

mod fxmss;

use crate::slh_dsa::{
    keygen::slh_dsa_keygen,
    params::{SLH_DSA_SHA2_128S, SlhDsaParams},
    sign::sign_with_randomizer,
    verify::slh_dsa_verify,
};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// BIP 363 reuses the SHA2-128s building blocks with a smaller FORS and
// hypertree. This private parameter set must never enter the FIPS 205 API.
const STATELESS: SlhDsaParams = SlhDsaParams {
    name: "SHRINCS stateless",
    h: 45,
    d: 5,
    hp: 9,
    a: 13,
    k: 10,
    m: 24, // 17-byte FORS digest, 5-byte tree index, 2-byte leaf index
    sig_bytes: 5776,
    ..SLH_DSA_SHA2_128S
};
const STATELESS_TAG: u8 = 0xff;
const INVALID_KEY: &str = "INVALID_KEY";

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyPair {
    pub pk: [u8; 48],
    pub sk: [u8; 82],
}

/// Generate both roots. The structure is `[0, UXMSS depth]` or `[1, BXMSS depth]`.
/// Never reuse a seed across schemes or tree structures.
pub fn keygen(seed: Option<&[u8]>, structure: [u8; 2]) -> Result<KeyPair, String> {
    if !fxmss::supported(structure) {
        return Err("Unsupported SHRINCS tree structure".into());
    }
    if seed.is_some_and(|s| s.len() != 48) {
        return Err("SHRINCS needs a 48-byte seed".into());
    }
    let sl = slh_dsa_keygen(seed, &STATELESS)?;
    let sf_root = fxmss::root(&sl.sk[..16], &sl.pk[..16], structure);
    let mut keys = KeyPair {
        pk: [0; 48],
        // Build SK_SL || structure || PK.root_SF directly in the fixed-size key.
        sk: std::array::from_fn(|i| match i {
            0..64 => sl.sk[i],
            64..66 => structure[i - 64],
            _ => sf_root[i - 66],
        }),
    };
    keys.pk[..32].copy_from_slice(&sl.pk);
    keys.pk[32..].copy_from_slice(&sf_root);
    Ok(keys)
}

/// Sign using the stateless path. Omit opt_rand for fresh hedging randomness.
/// The caller is responsible for the draft's 2^40 signatures per key budget.
pub fn sign(
    sk: &[u8],
    message: &[u8],
    context: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    if sk.len() != 82 || !fxmss::supported([sk[64], sk[65]]) {
        return Err(INVALID_KEY.into());
    }
    if context.len() > 255 || opt_rand.is_some_and(|r| r.len() != 16) {
        return Err("Invalid SHRINCS context or OptRand length".into());
    }
    // BIP 363 requires imported keys to match keygen. The remaining bytes
    // (seed and structure) are exactly those passed to keygen.
    let keys = keygen(Some(&sk[..48]), [sk[64], sk[65]])?;
    if keys.sk[48..] != sk[48..] {
        return Err(INVALID_KEY.into());
    }
    let bound = Zeroizing::new([&keys.pk[32..], message].concat());
    let sl = sign_with_randomizer(&keys.sk[..64], &bound, context, &STATELESS, opt_rand)?;
    let mut signature = Vec::with_capacity(1 + sl.len());
    signature.push(STATELESS_TAG);
    signature.extend_from_slice(&sl);
    Ok(signature)
}

/// Verify a raw SHRINCS signature. Malformed encodings fail closed.
pub fn verify(pk: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool {
    if pk.len() != 48 || context.len() > 255 || signature.is_empty() {
        return false;
    }
    if signature[0] != STATELESS_TAG {
        return fxmss::verify(pk, message, signature, context);
    }
    if signature.len() != 1 + STATELESS.sig_bytes {
        return false;
    }
    let bound = [&pk[32..], message].concat();
    slh_dsa_verify(&pk[..32], &bound, &signature[1..], context, &STATELESS).unwrap_or(false)
}

#[wasm_bindgen(js_name = shrincsKeyGen)]
pub fn wasm_keygen(seed: Option<Vec<u8>>, shape: u8, depth: u8) -> Result<JsValue, JsValue> {
    let seed = seed.map(Zeroizing::new);
    let keys = keygen(seed.as_ref().map(|s| s.as_slice()), [shape, depth])
        .map_err(|e| JsError::new(&e))?;
    let pair = js_sys::Object::new();
    js_sys::Reflect::set(
        &pair,
        &"publicKey".into(),
        &js_sys::Uint8Array::from(&keys.pk[..]),
    )?;
    js_sys::Reflect::set(
        &pair,
        &"secretKey".into(),
        &js_sys::Uint8Array::from(&keys.sk[..]),
    )?;
    Ok(pair.into())
}

#[wasm_bindgen(js_name = shrincsSign)]
pub fn wasm_sign(
    sk: Vec<u8>,
    message: &[u8],
    context: &[u8],
    opt_rand: Option<Vec<u8>>,
) -> Result<Vec<u8>, JsError> {
    let sk = Zeroizing::new(sk);
    let opt_rand = opt_rand.map(Zeroizing::new);
    sign(
        &sk,
        message,
        context,
        opt_rand.as_ref().map(|r| r.as_slice()),
    )
    .map_err(|e| JsError::new(&e))
}

#[wasm_bindgen(js_name = shrincsVerify)]
pub fn wasm_verify(pk: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool {
    verify(pk, message, signature, context)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_invalid_sizes_and_unbounded_tree_work() {
        for shape in [[0, 0], [1, 0], [1, 11], [1, 32], [2, 1]] {
            assert!(keygen(None, shape).is_err());
            let mut key = [0; 82];
            key[64..66].copy_from_slice(&shape);
            assert_eq!(sign(&key, b"", b"", None).unwrap_err(), INVALID_KEY);
        }
        for n in [0, 47, 49] {
            assert!(keygen(Some(&vec![0; n]), [0, 1]).is_err());
        }
        assert!(sign(&[], b"", b"", None).is_err());
        assert!(!verify(&[], b"", &[], b""));
        assert!(!verify(&[0; 48], b"", &[255; 5777], &[0; 256]));
    }

    #[test]
    fn strict_signature_encoding() {
        let pk = [0; 48];
        for height in 0..=255 {
            let sig = vec![height; 5778];
            for len in [0, 1, 547, 548, 4615, 4616, 5776, 5778] {
                assert!(!verify(&pk, b"", &sig[..len], b""));
            }
        }
        // A width of one byte does not make 2 a valid depth-1 leaf.
        let mut sig = [0; 548];
        sig[0] = 254;
        sig[17] = 2;
        assert!(!verify(&pk, b"", &sig, b""));
    }

    #[test]
    fn generated_key_layout_matches_both_tree_structures() {
        for structure in [[0, 3], [1, 3]] {
            let keys = keygen(None, structure).unwrap();
            let restored = keygen(Some(&keys.sk[..48]), structure).unwrap();
            assert_eq!(keys.pk, restored.pk);
            assert!(keys.sk == restored.sk);
            assert_eq!(&keys.sk[32..64], &keys.pk[..32]);
            assert_eq!(&keys.sk[64..66], &structure);
            assert_eq!(&keys.sk[66..], &keys.pk[32..]);
        }
    }

    #[test]
    fn reference_stateless_signature() {
        use sha2::{Digest, Sha256};
        let seed = std::array::from_fn::<_, 48, _>(|i| i as u8);
        let keys = keygen(Some(&seed), [0, 3]).unwrap();
        let sig = sign(&keys.sk, b"stateless", b"fips-crypto", Some(&keys.pk[..16])).unwrap();
        use std::fmt::Write;
        let mut digest = String::with_capacity(64);
        for byte in Sha256::digest(&sig) {
            write!(digest, "{byte:02x}").unwrap();
        }
        assert_eq!(
            digest,
            "6321e728e234a7a86450cb55d73f3c4568596ec12267f907ac5f62b94a3adf2e"
        );
        assert!(verify(&keys.pk, b"stateless", &sig, b"fips-crypto"));
        assert!(!verify(&keys.pk, b"stateless", &sig, b""));
    }

    #[test]
    fn reference_public_key() {
        let seed = std::array::from_fn::<_, 48, _>(|i| i as u8);
        let keys = keygen(Some(&seed), [0, 3]).unwrap();
        // Derived by the pinned BIP 363 Python reference.
        assert_eq!(&keys.pk[..16], &seed[32..]);
        assert_eq!(
            &keys.pk[16..],
            &[
                0x01, 0x7b, 0xd5, 0xa6, 0x3a, 0x0e, 0xc4, 0x68, 0x9a, 0x6e, 0x7a, 0xb0, 0x2a, 0x58,
                0x18, 0x2b, 0x6b, 0x2e, 0xb9, 0xe1, 0xc5, 0x1e, 0xa2, 0x09, 0xd0, 0x17, 0x22, 0x81,
                0x93, 0x9a, 0xf6, 0xbf,
            ]
        );
    }
}
