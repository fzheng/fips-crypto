//! FXMSS public-root derivation and shape-independent verification for BIP 363.
//! This module deliberately has no one-time signing or counter API.

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

type Node = [u8; 16];
const WOTS_HASH: u8 = 16;
const WOTS_PK: u8 = 17;
const TREE: u8 = 18;
const WOTS_PRF: u8 = 21;
const WOTS_GRIND: u8 = 22;
const CHAINS: usize = 32;
const CHAIN_END: u8 = 15;
const CONSTANT_SUM: u16 = 240;
const WOTS_BYTES: usize = 2 + CHAINS * 16;
const HEIGHT: u8 = 255;

// BXMSS has 2^depth leaves. Bound work even when validating untrusted secret
// keys. Verification does not need the shape or this local generation limit.
pub(super) fn supported([shape, depth]: [u8; 2]) -> bool {
    matches!((shape, depth), (0, 1..=255) | (1, 1..=10))
}

#[derive(Clone, Copy)]
struct Position {
    height: u8,
    index: u32,
}

impl Position {
    // The draft limits the leaf index to 32 bits but hashes its 64-bit encoding.
    fn encode(self) -> [u8; 9] {
        let mut out = [0; 9];
        out[0] = self.height;
        out[5..].copy_from_slice(&self.index.to_be_bytes());
        out
    }

    fn address(self, kind: u8) -> [u8; 22] {
        let mut addr = [0; 22];
        addr[..9].copy_from_slice(&self.encode());
        addr[9] = kind;
        addr
    }
}

struct Domain(Sha256);

impl Domain {
    fn new(pk_seed: &[u8]) -> Self {
        Self(Sha256::new().chain_update(pk_seed).chain_update([0; 48]))
    }

    fn hash(&self, address: &[u8], data: &[u8]) -> Node {
        let mut digest = self
            .0
            .clone()
            .chain_update(address)
            .chain_update(data)
            .finalize();
        let node = digest[..16].try_into().unwrap();
        digest[..].zeroize();
        node
    }

    fn parent(&self, pos: Position, left: Node, right: Node) -> Node {
        self.hash(&pos.address(TREE), [left, right].as_flattened())
    }

    // During keygen derive each chain start with the tree-specific PRF.
    // During verification resume each chain at the corresponding signed digit.
    fn wots_pk(&self, pos: Position, source: WotsInput<'_>) -> Node {
        let mut endpoints = [[0; 16]; CHAINS];
        let mut addr = pos.address(WOTS_HASH);
        for (i, end) in endpoints.iter_mut().enumerate() {
            addr[17] = i as u8;
            let (start, mut node) = match source {
                WotsInput::Key(sk_seed, structure) => {
                    let mut prf = pos.address(WOTS_PRF);
                    prf[10..12].copy_from_slice(&structure);
                    prf[17] = i as u8;
                    (0, self.hash(&prf, sk_seed))
                }
                WotsInput::Signature(chains, digits) => {
                    (digits[i], chains[16 * i..16 * (i + 1)].try_into().unwrap())
                }
            };
            for step in start..CHAIN_END {
                addr[21] = step;
                node = self.hash(&addr, &node);
            }
            *end = node;
            node.zeroize();
        }
        self.hash(&pos.address(WOTS_PK), endpoints.as_flattened())
    }

    fn balanced(&self, pos: Position, remaining: u8, key: WotsInput<'_>) -> Node {
        if remaining == 0 {
            return self.wots_pk(pos, key);
        }
        let child = Position {
            height: pos.height - 1,
            index: pos.index * 2,
        };
        let left = self.balanced(child, remaining - 1, key);
        let right = self.balanced(
            Position {
                index: child.index + 1,
                ..child
            },
            remaining - 1,
            key,
        );
        self.parent(pos, left, right)
    }
}

#[derive(Clone, Copy)]
enum WotsInput<'a> {
    Key(&'a [u8], [u8; 2]),
    Signature(&'a [u8], &'a [u8; CHAINS]),
}

pub(super) fn root(sk_seed: &[u8], pk_seed: &[u8], structure: [u8; 2]) -> Node {
    let domain = Domain::new(pk_seed);
    let key = WotsInput::Key(sk_seed, structure);
    let [shape, depth] = structure;
    if shape == 1 {
        return domain.balanced(
            Position {
                height: HEIGHT,
                index: 0,
            },
            depth,
            key,
        );
    }
    // UXMSS is a left spine with a single WOTS+C right sibling at each level.
    let bottom = HEIGHT - depth;
    let mut left = domain.wots_pk(
        Position {
            height: bottom,
            index: 0,
        },
        key,
    );
    for height in bottom..HEIGHT {
        let right = domain.wots_pk(Position { height, index: 1 }, key);
        left = domain.parent(
            Position {
                height: height + 1,
                index: 0,
            },
            left,
            right,
        );
    }
    left
}

// BIP 363 H_msg_sf binds the other (stateless) root to the contextualized
// message. Both passes include the leaf position.
fn message_digest(pk: &[u8], r: &[u8], pos: Position, message: &[u8], context: &[u8]) -> [u8; 32] {
    let prefix = Sha256::new().chain_update(r).chain_update(&pk[..16]);
    let inner = prefix
        .clone()
        .chain_update(&pk[32..])
        .chain_update(pos.encode())
        .chain_update([0, context.len() as u8])
        .chain_update(context)
        .chain_update(&pk[16..32])
        .chain_update(message)
        .finalize();
    prefix
        .chain_update(inner)
        .chain_update(pos.encode())
        .finalize()
        .into()
}

fn wots_digits(hashed: Node) -> Option<[u8; CHAINS]> {
    let mut digits = [0; CHAINS];
    for (pair, byte) in digits.chunks_exact_mut(2).zip(hashed) {
        pair.copy_from_slice(&[byte >> 4, byte & 15]);
    }
    let sum = digits.iter().copied().map(u16::from).sum::<u16>();
    (sum == CONSTANT_SUM).then_some(digits)
}

pub(super) fn verify(pk: &[u8], message: &[u8], sig: &[u8], context: &[u8]) -> bool {
    let depth = (HEIGHT - sig[0]) as usize;
    let width = depth.min(32).div_ceil(8);
    if sig.len() != 17 + width + WOTS_BYTES + 16 * depth {
        return false;
    }
    let mut index = [0; 4];
    index[4 - width..].copy_from_slice(&sig[17..17 + width]);
    let mut pos = Position {
        height: sig[0],
        index: u32::from_be_bytes(index),
    };
    if depth < 32 && pos.index >= (1u32 << depth) {
        return false;
    }

    let domain = Domain::new(&pk[..16]);
    let digest = message_digest(pk, &sig[1..17], pos, message, context);
    let (wots, auth) = sig[17 + width..].split_at(WOTS_BYTES);
    // H_grind uses only the first ten address bytes, then digest || 0^64 || counter.
    let mut grind = [0; 42];
    grind[..32].copy_from_slice(&digest);
    grind[40..].copy_from_slice(&wots[..2]);
    let hashed = domain.hash(&pos.address(WOTS_GRIND)[..10], &grind);
    let Some(digits) = wots_digits(hashed) else {
        return false;
    };
    let mut node = domain.wots_pk(pos, WotsInput::Signature(&wots[2..], &digits));
    for sibling in auth.chunks_exact(16) {
        let sibling: Node = sibling.try_into().unwrap();
        let is_left = pos.index & 1 == 0;
        pos.index >>= 1;
        pos.height += 1;
        node = if is_left {
            domain.parent(pos, node, sibling)
        } else {
            domain.parent(pos, sibling, node)
        };
    }
    node == pk[32..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wots_c_requires_exact_sum_before_chain_recovery() {
        // 16 pairs of (7, 8) sum to 240. Decode the high nibble first.
        let mut hashed = [0x78; 16];
        let digits = wots_digits(hashed).unwrap();
        assert!(digits.chunks_exact(2).all(|pair| pair == [7, 8]));
        hashed[15] = 0x77;
        assert_eq!(wots_digits(hashed), None); // 239
        hashed[15] = 0x79;
        assert_eq!(wots_digits(hashed), None); // 241
        assert_eq!(wots_digits([0xff; 16]), None); // 480 requires a wide sum
    }
}
