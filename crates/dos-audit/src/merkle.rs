//! Merkle tree over the log's entry hashes, as RFC 6962 section 2.1 (Certificate
//! Transparency) defines it, with the proof verification algorithms of RFC 9162 section 2.1.
//!
//! Leaf `i` is `SHA-256(0x00 || entry_hash_i)` (the 32 bytes of entry `i`'s `entry_hash`); an
//! inner node is `SHA-256(0x01 || left || right)`; the root of the empty tree is `SHA-256("")`.
//! An inclusion proof shows one entry is in the tree of a signed head without revealing any
//! other entry; a consistency proof shows a later head extends an earlier one (no rewrite).

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

/// `SHA-256(0x00 || data)`.
pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(data);
    h.finalize().into()
}

fn node(l: &Hash, r: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

/// Largest power of two strictly less than `n` (`n >= 2`).
fn split(n: usize) -> usize {
    let mut k = 1usize;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle tree hash of `leaves` (already leaf-hashed). RFC 6962 MTH.
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => Sha256::digest([]).into(),
        [one] => *one,
        _ => {
            let (l, r) = leaves.split_at(split(leaves.len()));
            node(&root(l), &root(r))
        }
    }
}

/// Audit path for leaf `index` in the tree of `leaves`. `None` if `index` is out of range.
pub fn inclusion_proof(leaves: &[Hash], index: usize) -> Option<Vec<Hash>> {
    if index >= leaves.len() {
        return None;
    }
    let mut out = Vec::new();
    path(index, leaves, &mut out);
    Some(out)
}

fn path(m: usize, d: &[Hash], out: &mut Vec<Hash>) {
    if d.len() <= 1 {
        return;
    }
    let k = split(d.len());
    let (l, r) = d.split_at(k);
    if m < k {
        path(m, l, out);
        out.push(root(r));
    } else {
        path(m - k, r, out);
        out.push(root(l));
    }
}

/// RFC 9162 2.1.3.2: does `proof` show `leaf` at `index` in a tree of `size` with `root`?
pub fn verify_inclusion(leaf: &Hash, index: u64, size: u64, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fnn, mut snn) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if snn == 0 {
            return false;
        }
        if fnn & 1 == 1 || fnn == snn {
            r = node(p, &r);
            while fnn & 1 == 0 && fnn != 0 {
                fnn >>= 1;
                snn >>= 1;
            }
        } else {
            r = node(&r, p);
        }
        fnn >>= 1;
        snn >>= 1;
    }
    snn == 0 && r == *root
}

/// Consistency proof that the tree of the first `m` leaves is a prefix of the tree of all
/// `leaves`. `None` unless `1 <= m <= leaves.len()`. Empty when `m == leaves.len()`.
pub fn consistency_proof(leaves: &[Hash], m: usize) -> Option<Vec<Hash>> {
    if m == 0 || m > leaves.len() {
        return None;
    }
    let mut out = Vec::new();
    subproof(m, leaves, true, &mut out);
    Some(out)
}

fn subproof(m: usize, d: &[Hash], whole: bool, out: &mut Vec<Hash>) {
    let n = d.len();
    if m == n {
        if !whole {
            out.push(root(d));
        }
        return;
    }
    let k = split(n);
    let (l, r) = d.split_at(k);
    if m <= k {
        subproof(m, l, whole, out);
        out.push(root(r));
    } else {
        subproof(m - k, r, false, out);
        out.push(root(l));
    }
}

/// RFC 9162 2.1.4.2: does `proof` show the tree (`m`, `old`) is a prefix of (`n`, `new`)?
/// `m == n` needs an empty proof and equal roots. `m == 0` is refused (nothing to prove).
pub fn verify_consistency(m: u64, n: u64, old: &Hash, new: &Hash, proof: &[Hash]) -> bool {
    if m == 0 || m > n {
        return false;
    }
    if m == n {
        return proof.is_empty() && old == new;
    }
    let mut items: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if m.is_power_of_two() {
        items.push(*old);
    }
    items.extend_from_slice(proof);
    let Some((first, rest)) = items.split_first() else {
        return false;
    };
    let (mut fnn, mut snn) = (m - 1, n - 1);
    while fnn & 1 == 1 {
        fnn >>= 1;
        snn >>= 1;
    }
    let (mut fr, mut sr) = (*first, *first);
    for c in rest {
        if snn == 0 {
            return false;
        }
        if fnn & 1 == 1 || fnn == snn {
            fr = node(c, &fr);
            sr = node(c, &sr);
            while fnn & 1 == 0 && fnn != 0 {
                fnn >>= 1;
                snn >>= 1;
            }
        } else {
            sr = node(&sr, c);
        }
        fnn >>= 1;
        snn >>= 1;
    }
    fr == *old && sr == *new && snn == 0
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n).map(|i| leaf_hash(&(i as u64).to_be_bytes())).collect()
    }

    #[test]
    fn empty_root_is_sha256_of_nothing() {
        assert_eq!(
            dos_core::sign::hex_encode(&root(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn every_inclusion_proof_verifies_and_no_other_index() {
        for n in 1..=33usize {
            let l = leaves(n);
            let r = root(&l);
            for i in 0..n {
                let p = inclusion_proof(&l, i).unwrap_or_default();
                assert!(verify_inclusion(&l[i], i as u64, n as u64, &p, &r), "n={n} i={i}");
                for j in 0..n {
                    if j != i {
                        assert!(!verify_inclusion(&l[i], j as u64, n as u64, &p, &r));
                    }
                }
                // (The same path can be valid for another size whose tree has the same shape along
                // it; the size is bound by the signed tree head, not by the proof.)
                assert!(!verify_inclusion(&l[i], n as u64, n as u64, &p, &r));
                let mut bad = p.clone();
                if let Some(x) = bad.first_mut() {
                    x[0] ^= 1;
                    assert!(!verify_inclusion(&l[i], i as u64, n as u64, &bad, &r));
                }
                let mut longer = p.clone();
                longer.push([0; 32]);
                assert!(!verify_inclusion(&l[i], i as u64, n as u64, &longer, &r));
            }
        }
    }

    #[test]
    fn every_consistency_proof_verifies_and_a_rewrite_does_not() {
        for n in 1..=33usize {
            let l = leaves(n);
            let rn = root(&l);
            for m in 1..=n {
                let rm = root(&l[..m]);
                let p = consistency_proof(&l, m).unwrap_or_default();
                assert!(verify_consistency(m as u64, n as u64, &rm, &rn, &p), "m={m} n={n}");
                // A rewritten prefix: change leaf 0 of the old tree.
                let mut forged = l[..m].to_vec();
                forged[0][0] ^= 1;
                assert!(!verify_consistency(m as u64, n as u64, &root(&forged), &rn, &p));
                if !p.is_empty() {
                    let mut bad = p.clone();
                    bad[0][0] ^= 1;
                    assert!(!verify_consistency(m as u64, n as u64, &rm, &rn, &bad));
                }
            }
        }
    }
}
