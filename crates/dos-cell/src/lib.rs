//! The pure core of the cell. No I/O, no clock, no state: everything the caller can influence
//! goes through `parse`, `consented` and `allowed`. Theorems: `formal/cell/Cell.lean`.
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};

/// Longest accepted command, without the newline.
pub const MAX_LINE: usize = 1200;
/// Most people whose yes one thing can need.
pub const MAX_HOLDERS: usize = 8;
/// Longest time an approval may still be valid when it is used, in seconds.
pub const TTL: u64 = 3600;
/// In the title file: this thing is never deleted, whoever signs.
pub const NOBODY: &str = "nobody";

pub type Sig = [u8; 64];
/// Thing to the people whose yes it needs. An empty list means nobody can agree to it.
pub type Titles = BTreeMap<String, Vec<(String, VerifyingKey)>>;

/// What every holder signs: delete `id`, as its decision number `seq`, before `exp` (Unix time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub id: String,
    pub seq: u64,
    pub exp: u64,
}

/// Everything the kernel understands. There is no reason, priority or override to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmd {
    List,
    /// One signature per holder, in the order `list` shows them.
    Delete(Approval, Vec<Sig>),
    /// A holder takes back decision number `seq` of `id`.
    Withdraw(String, u64, String, Sig),
}

/// 1 to 64 of `a-z 0-9 _ - .`, not starting with a dot. So never a path.
#[must_use]
pub fn valid_id(s: &str) -> bool {
    !s.starts_with('.')
        && (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.'))
}

/// Read who the people are (`name key`) and whose each thing is (`thing person...`). Refuses the
/// whole setup on: a person who is a thing, one key under two names, a weak key, a thing listed
/// twice or without anyone, a holder who is not a known person, a holder named twice for one thing.
///
/// "One key under two names" is about the secret, not the bytes: a key must lie in the
/// prime-order subgroup and be written in its one canonical spelling. Otherwise the secret of
/// `A` also signs for `A + T` (T a point of small order) and for a second spelling of `A`.
pub fn load(people: &str, titles: &str) -> Result<Titles, String> {
    let mut keys = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for line in people.lines() {
        let bad = || format!("people: {line}");
        let (name, hex) = line.split_once(' ').ok_or_else(bad)?;
        let bytes: [u8; 32] = unhex(hex).ok_or_else(bad)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| bad())?;
        let point = key.to_edwards();
        let one_spelling = point.is_torsion_free() && point.compress().to_bytes() == bytes;
        if !valid_id(name) || name == NOBODY || key.is_weak() || !one_spelling {
            return Err(bad());
        }
        if !seen.insert(bytes) {
            return Err(bad());
        }
        if keys.insert(name.to_owned(), key).is_some() {
            return Err(bad());
        }
    }
    let mut out = Titles::new();
    for line in titles.lines() {
        let bad = || format!("titles: {line}");
        let mut words = line.split(' ');
        let id = words.next().filter(|i| valid_id(i)).ok_or_else(bad)?;
        let names: Vec<&str> = words.collect();
        let holders = if names == [NOBODY] {
            Vec::new()
        } else {
            let known = |n: &&str| Some(((*n).to_owned(), *keys.get(*n)?));
            let all: Option<Vec<_>> = names.iter().map(known).collect();
            let once = names.iter().collect::<BTreeSet<_>>().len() == names.len();
            all.filter(|a| once && (1..=MAX_HOLDERS).contains(&a.len()))
                .ok_or_else(bad)?
        };
        if keys.contains_key(id) || out.insert(id.to_owned(), holders).is_some() {
            return Err(bad());
        }
    }
    Ok(out)
}

#[must_use]
pub fn render(cmd: &Cmd) -> String {
    match cmd {
        Cmd::List => "list".into(),
        Cmd::Delete(a, sigs) => {
            let sigs: Vec<String> = sigs.iter().map(|s| hex(s)).collect();
            format!("delete {} {} {} {}", a.id, a.seq, a.exp, sigs.join(" "))
        }
        Cmd::Withdraw(id, seq, who, sig) => format!("withdraw {id} {seq} {who} {}", hex(sig)),
    }
}

/// Accepts a line only if it is exactly what `render` writes for the result. One meaning, one
/// spelling: no leading zeros, signs, extra spaces, upper case or trailing bytes.
#[must_use]
pub fn parse(line: &[u8]) -> Option<Cmd> {
    if line.len() > MAX_LINE {
        return None;
    }
    let text = std::str::from_utf8(line).ok()?;
    let parts: Vec<&str> = text.split(' ').collect();
    let cmd = match parts.as_slice() {
        ["list"] => Cmd::List,
        ["delete", id, seq, exp, sigs @ ..]
            if valid_id(id) && (1..=MAX_HOLDERS).contains(&sigs.len()) =>
        {
            let (seq, exp) = (seq.parse().ok()?, exp.parse().ok()?);
            let id = (*id).into();
            let sigs: Option<Vec<Sig>> = sigs.iter().map(|s| unhex(s)).collect();
            Cmd::Delete(Approval { id, seq, exp }, sigs?)
        }
        ["withdraw", id, seq, who, sig] if valid_id(id) && valid_id(who) => {
            let seq = seq.parse().ok()?;
            Cmd::Withdraw((*id).into(), seq, (*who).into(), unhex(sig)?)
        }
        _ => return None,
    };
    (render(&cmd) == text).then_some(cmd)
}

/// The signed bytes. `cell` names this kernel, so a signature is useless at another one.
#[must_use]
pub fn delete_message(cell: &str, a: &Approval) -> Vec<u8> {
    let Approval { id, seq, exp } = a;
    format!("decision-os/v1/cell\0{cell}\0delete {id} {seq} {exp}").into_bytes()
}

#[must_use]
pub fn withdraw_message(cell: &str, id: &str, seq: u64) -> Vec<u8> {
    format!("decision-os/v1/cell\0{cell}\0withdraw {id} {seq}").into_bytes()
}

#[must_use]
pub fn signed(key: &VerifyingKey, message: &[u8], sig: &Sig) -> bool {
    key.verify_strict(message, &Signature::from_bytes(sig))
        .is_ok()
}

/// There is a holder, and every holder signed this very approval.
#[must_use]
pub fn consented(cell: &str, a: &Approval, holders: &[(String, VerifyingKey)], s: &[Sig]) -> bool {
    let m = delete_message(cell, a);
    !holders.is_empty()
        && holders.len() == s.len()
        && holders.iter().zip(s).all(|((_, k), s)| signed(k, &m, s))
}

/// The whole decision. `used` is how many numbers of this thing are spent.
#[must_use]
pub fn allowed(a: &Approval, used: u64, now: u64, ttl: u64, consented: bool, exists: bool) -> bool {
    a.seq == used && now < a.exp && a.exp <= now.saturating_add(ttl) && consented && exists
}

#[must_use]
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[must_use]
pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let digit = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut bytes = s.bytes();
    let mut out = [0u8; N];
    for slot in &mut out {
        *slot = digit(bytes.next()?)? * 16 + digit(bytes.next()?)?;
    }
    bytes.next().is_none().then_some(out)
}
