//! The pure core against the Lean table, the grammar (one meaning, one spelling), and the
//! ownership rules on every combination of signers.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use dos_cell::{
    Approval, Cmd, MAX_HOLDERS, MAX_LINE, Sig, allowed, consented, delete_message, hex, load,
    parse, render, signed, valid_id, withdraw_message,
};
use ed25519_dalek::{Signer, SigningKey};

#[test]
fn allowed_is_the_lean_definition() {
    let mut rows = 0;
    for line in include_str!("lean/allowed.tsv").lines() {
        let v: Vec<u64> = line.split('\t').map(|x| x.parse().unwrap()).collect();
        let a = Approval {
            id: "a".into(),
            seq: v[1],
            exp: v[3],
        };
        let got = allowed(&a, v[0], v[2], 2, v[4] == 1, v[5] == 1);
        assert_eq!(got, v[6] == 1, "{line}");
        rows += 1;
    }
    assert_eq!(rows, 1344);
}

fn good() -> [String; 3] {
    let a = Approval {
        id: "f001".into(),
        seq: 7,
        exp: 1_800_000_000,
    };
    [
        render(&Cmd::Delete(a.clone(), vec![[0xab; 64]])),
        render(&Cmd::Delete(a, vec![[0xab; 64]; 2])),
        render(&Cmd::Withdraw("f001".into(), 7, "ali".into(), [0xab; 64])),
    ]
}

/// Every single-byte change and insertion of good commands, and 2 million random edits:
/// whatever `parse` accepts, it accepts in exactly one spelling, with plain names.
#[test]
fn one_meaning_one_spelling() {
    let check = |l: &[u8]| {
        let Some(c) = parse(l) else { return 0u32 };
        assert_eq!(render(&c).as_bytes(), l);
        assert!(l.len() <= MAX_LINE);
        if let Cmd::Delete(Approval { id, .. }, _) | Cmd::Withdraw(id, ..) = &c {
            assert!(valid_id(id) && !id.contains('/') && id != "..");
        }
        1
    };
    let mut accepted = 0;
    for good in good() {
        assert!(parse(good.as_bytes()).is_some());
        for i in 0..=good.len() {
            for b in 0..=255u8 {
                let mut l = good.clone().into_bytes();
                l.insert(i, b);
                accepted += check(&l);
                if i < good.len() {
                    let mut l = good.clone().into_bytes();
                    l[i] = b;
                    accepted += check(&l);
                }
            }
        }
    }
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut r = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        usize::try_from(x >> 33).unwrap()
    };
    let alphabet = b" \n\0/.._-+0019afAFzdeletlis\xc3\xa9\xff;'";
    let good = good();
    for _ in 0..2_000_000 {
        let pick = r() % 4;
        let mut l = good
            .get(pick)
            .map_or(b"list".to_vec(), |g| g.clone().into_bytes());
        for _ in 0..=r() % 4 {
            let (at, b) = (r() % (l.len() + 1), alphabet[r() % alphabet.len()]);
            match r() % 3 {
                0 => l.insert(at, b),
                1 if at < l.len() => l[at] = b,
                _ if at < l.len() => {
                    l.remove(at);
                }
                _ => {}
            }
        }
        accepted += check(&l);
    }
    assert!(
        accepted > 1000,
        "the test must reach accepted inputs: {accepted}"
    );
}

#[test]
fn refused_spellings() {
    let [g, _, w] = good();
    let many = Cmd::Delete(
        Approval {
            id: "a".into(),
            seq: 0,
            exp: 0,
        },
        vec![[0; 64]; MAX_HOLDERS + 1],
    );
    for bad in [
        g.replace("f001", "../f001"),
        g.replace("f001", ".."),
        g.replace("f001", "/etc/passwd"),
        g.replace("f001", "F001"),
        g.replace("f001", ""),
        g.replace("f001", "f001;drop"),
        g.replace(" 7 ", " 07 "),
        g.replace(" 7 ", " +7 "),
        g.replace("ab", "AB"),
        g.replace(' ', "  "),
        format!("{g} "),
        format!("{g}\r"),
        format!("list\n{g}"),
        "LIST".into(),
        "list ".into(),
        String::new(),
        "delete f001".into(),
        render(&many),
        "delete f001 0 9".into(),
        "delete f001 0 9 ".into(),
        w.replace("ali", "../ali"),
        format!("{g} urgent"),
        format!("{g} reason=safety"),
        g.replace("delete", "force-delete"),
    ] {
        assert_eq!(parse(bad.as_bytes()), None, "{bad:?}");
    }
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn person(name: &str, n: u8) -> String {
    format!("{name} {}\n", hex(key(n).verifying_key().as_bytes()))
}

/// Three holders, five possible signers for each place: only the one right combination of 125
/// is a yes. Fewer, more, reordered and repeated signatures are a no.
#[test]
fn only_all_holders_in_their_own_name() {
    let t = load(
        &(person("ali", 1) + &person("sara", 2) + &person("omid", 3)),
        "x ali sara omid",
    );
    let t = t.unwrap();
    let a = Approval {
        id: "x".into(),
        seq: 0,
        exp: 9,
    };
    let sig = |n: usize| {
        key(u8::try_from(n).unwrap())
            .sign(&delete_message("c", &a))
            .to_bytes()
    };
    let sigs: Vec<Sig> = (0..6).map(sig).collect();
    let mut yes = 0;
    for i in 1..6 {
        for j in 1..6 {
            for k in 1..6 {
                let ok = consented("c", &a, &t["x"], &[sigs[i], sigs[j], sigs[k]]);
                assert_eq!(ok, (i, j, k) == (1, 2, 3));
                yes += u32::from(ok);
            }
        }
    }
    assert_eq!(yes, 1);
    assert!(!consented("c", &a, &t["x"], &sigs[1..3]));
    assert!(!consented("c", &a, &t["x"], &sigs[1..5]));
    assert!(!consented("c", &a, &[], &[]), "no holder is not a yes");
    assert!(!consented("c", &a, &[], &sigs));
}

/// A signature covers the cell, the act, the thing, the number and the expiry.
#[test]
fn a_signature_fits_one_decision() {
    let k = key(7);
    let a = Approval {
        id: "f001".into(),
        seq: 3,
        exp: 50,
    };
    let sig = k.sign(&delete_message("files", &a)).to_bytes();
    let ok = |cell: &str, a: &Approval| signed(&k.verifying_key(), &delete_message(cell, a), &sig);
    assert!(ok("files", &a));
    assert!(!ok("file", &a));
    assert!(!ok(
        "files",
        &Approval {
            id: "f002".into(),
            ..a.clone()
        }
    ));
    assert!(!ok(
        "files",
        &Approval {
            seq: 4,
            ..a.clone()
        }
    ));
    assert!(!ok(
        "files",
        &Approval {
            exp: 51,
            ..a.clone()
        }
    ));
    assert!(!signed(
        &key(8).verifying_key(),
        &delete_message("files", &a),
        &sig
    ));
    assert!(!signed(
        &k.verifying_key(),
        &withdraw_message("files", "f001", 3),
        &sig
    ));
}

#[test]
fn a_setup_that_breaks_a_principle_does_not_load() {
    let two = person("ali", 1) + &person("sara", 2);
    let t = load(&two, "x ali\ny ali sara\nz nobody\n").unwrap();
    assert_eq!((t["x"].len(), t["y"].len(), t["z"].len()), (1, 2, 0));
    let weak = format!("ali {}\n", hex(&[0; 32]));
    let same = person("ali", 1) + &person("sara", 1);
    for (people, titles, why) in [
        (two.as_str(), "sara ali", "a person is nobody's thing"),
        (&two, "x", "a thing without anyone"),
        (&two, "x omid", "a holder nobody knows"),
        (&two, "x ali nobody", "nobody beside somebody"),
        (&two, "x ali\nx sara", "two titles for one thing"),
        (&two, "../x ali", "a path"),
        (&two, "x  ali", "two spaces"),
        (&same, "x ali sara", "one key posing as two people"),
        (&weak, "x ali", "a weak key"),
        (
            &(two.clone() + &person("ali", 3)),
            "x ali",
            "two people with one name",
        ),
        (&person("nobody", 1), "x nobody", "a person called nobody"),
    ] {
        assert!(load(people, titles).is_err(), "{why}");
    }
}
