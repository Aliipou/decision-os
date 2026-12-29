//! Keeps a compiled copy of `allowed` for `verif/cell-binary/prove.py`, and prints where its
//! fields are.
use dos_cell::{Approval, allowed};
use std::mem::{offset_of, size_of};

type Allowed = fn(&Approval, u64, u64, u64, bool, bool) -> bool;

fn main() {
    let f: Allowed = std::hint::black_box(allowed);
    let a = Approval {
        id: "a".into(),
        seq: 0,
        exp: 2,
    };
    assert!(f(&a, 0, 1, 1, true, true));
    let (seq, exp) = (offset_of!(Approval, seq), offset_of!(Approval, exp));
    println!("{seq} {exp} {}", size_of::<Approval>());
}
