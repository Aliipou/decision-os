//! The shell around the core: one socket in, one directory out, one append-only log.
//!
//! The log is the only state. Each entry is the signed command that spent a number, so the log
//! proves itself, and writing the entry is what spends it. The entry is on disk BEFORE the file
//! is deleted: a crash can lose a deletion, never repeat one.
#[cfg(unix)]
mod unix {
    use dos_cell::{Approval, Cmd, MAX_LINE, Sig, TTL, Titles, allowed, consented};
    use dos_cell::{NOBODY, withdraw_message};
    use dos_cell::{delete_message, hex, load, parse, render, signed, unhex, valid_id};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use std::fs::{self, File, OpenOptions};
    use std::io::{Error, Read, Result, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    struct Cell {
        name: String,
        titles: Titles,
        root: PathBuf,
        log: File,
        used: BTreeMap<String, u64>,
    }

    fn now() -> Result<u64> {
        let t = SystemTime::now().duration_since(UNIX_EPOCH);
        t.map(|d| d.as_secs()).map_err(Error::other)
    }

    impl Cell {
        fn open(name: &str, root: &str, log: &str, people: &str, titles: &str) -> Result<Self> {
            if !valid_id(name) {
                return Err(Error::other("bad cell name"));
            }
            let read = |p| fs::read_to_string(p);
            let titles = load(&read(people)?, &read(titles)?).map_err(Error::other)?;
            // A missing log is an error, not empty: a lost log must not make old approvals new.
            let mut file = OpenOptions::new().read(true).append(true).open(log)?;
            let mut text = Vec::new();
            file.read_to_end(&mut text)?;
            // A half-written last entry never reached its deletion, so it did not happen.
            let whole = text.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            if whole < text.len() {
                file.set_len(u64::try_from(whole).map_err(Error::other)?)?;
                file.sync_all()?;
                text.truncate(whole);
            }
            let mut used = BTreeMap::new();
            for line in text.split_inclusive(|b| *b == b'\n') {
                match parse(line.strip_suffix(b"\n").unwrap_or(line)) {
                    Some(Cmd::Delete(Approval { id, .. }, _) | Cmd::Withdraw(id, ..)) => {
                        *used.entry(id).or_insert(0) += 1;
                    }
                    _ => return Err(Error::other("the log is damaged")),
                }
            }
            Ok(Self {
                name: name.into(),
                titles,
                root: root.into(),
                log: file,
                used,
            })
        }

        fn used(&self, id: &str) -> u64 {
            self.used.get(id).copied().unwrap_or(0)
        }

        fn exists(&self, id: &str) -> bool {
            fs::symlink_metadata(self.root.join(id)).is_ok_and(|m| m.is_file())
        }

        /// Spend the number, in memory first: a failed write must not leave it usable.
        fn spend(&mut self, id: &str, cmd: &Cmd) -> Result<()> {
            *self.used.entry(id.into()).or_insert(0) += 1;
            self.log.write_all((render(cmd) + "\n").as_bytes())?;
            self.log.sync_all()
        }

        fn list(&self) -> String {
            let mut out = String::new();
            for (id, holders) in self.titles.iter().filter(|(id, _)| self.exists(id)) {
                let names: Vec<&str> = holders.iter().map(|(n, _)| n.as_str()).collect();
                let names = if names.is_empty() {
                    vec![NOBODY]
                } else {
                    names
                };
                out += &format!("{id} {} {}\n", self.used(id), names.join(" "));
            }
            out
        }

        fn delete(&mut self, a: &Approval, sigs: &[Sig]) -> Result<bool> {
            let Some(holders) = self.titles.get(&a.id) else {
                return Ok(false); // nobody knows whose it is, so nobody can agree
            };
            let yes = consented(&self.name, a, holders, sigs);
            if !allowed(a, self.used(&a.id), now()?, TTL, yes, self.exists(&a.id)) {
                return Ok(false);
            }
            self.spend(&a.id, &Cmd::Delete(a.clone(), sigs.to_vec()))?;
            #[cfg(debug_assertions)]
            if std::env::var_os("DOS_CELL_CRASH").is_some() {
                std::process::abort(); // test hook, absent from release builds
            }
            fs::remove_file(self.root.join(&a.id))?;
            Ok(true)
        }

        fn withdraw(&mut self, id: &str, seq: u64, who: &str, sig: &Sig) -> Result<bool> {
            let m = withdraw_message(&self.name, id, seq);
            let holders = self.titles.get(id).map_or(&[][..], Vec::as_slice);
            let ok = holders.iter().any(|(n, k)| n == who && signed(k, &m, sig));
            if ok && seq == self.used(id) {
                self.spend(id, &Cmd::Withdraw(id.into(), seq, who.into(), *sig))?;
                return Ok(true);
            }
            Ok(false)
        }

        fn answer(&mut self, line: &[u8]) -> Result<String> {
            Ok(match parse(line) {
                Some(Cmd::List) => self.list(),
                Some(Cmd::Delete(a, s)) if self.delete(&a, &s)? => "deleted\n".into(),
                Some(Cmd::Withdraw(i, n, w, s)) if self.withdraw(&i, n, &w, &s)? => {
                    "withdrawn\n".into()
                }
                _ => "no\n".into(),
            })
        }
    }

    /// One line, at most `MAX_LINE` bytes, within two seconds.
    fn read_line(s: &mut UnixStream) -> Result<Vec<u8>> {
        let end = Instant::now() + Duration::from_secs(2);
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while line.len() <= MAX_LINE {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::other("too slow"));
            }
            s.set_read_timeout(Some(left))?;
            s.read_exact(&mut b)?;
            if b == *b"\n" {
                return Ok(line);
            }
            line.extend_from_slice(&b);
        }
        Err(Error::other("too long"))
    }

    fn serve(mut cell: Cell, socket: &str) -> Result<()> {
        if Path::new(socket).exists() {
            fs::remove_file(socket)?;
        }
        let l = UnixListener::bind(socket)?;
        fs::set_permissions(socket, fs::Permissions::from_mode(0o660))?;
        for s in l.incoming() {
            let mut s = s?;
            s.set_write_timeout(Some(Duration::from_secs(2)))?;
            let reply = match read_line(&mut s) {
                Ok(line) => cell.answer(&line).unwrap_or_else(|e| {
                    eprintln!("dos-cell: {e}");
                    "no\n".into()
                }),
                Err(_) => "no\n".into(),
            };
            let _ = s.write_all(reply.as_bytes()); // the agent may be gone; nothing depends on it
        }
        Ok(())
    }

    fn new_file(path: &str, mode: u32, text: &str) -> Result<()> {
        let mut o = OpenOptions::new();
        let mut f = o.write(true).create_new(true).mode(mode).open(path)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    }

    fn secret(path: &str) -> Result<SigningKey> {
        let seed = unhex(fs::read_to_string(path)?.trim_end());
        let seed = seed.ok_or_else(|| Error::other("bad key file"))?;
        Ok(SigningKey::from_bytes(&seed))
    }

    /// On the person's OWN device: show what is signed, and want the thing's name typed.
    fn confirm(id: &str, what: &str) -> Result<()> {
        eprintln!("{what}\nType {id} to sign:");
        let mut typed = String::new();
        std::io::stdin().read_line(&mut typed)?;
        (typed.trim_end() == id)
            .then_some(())
            .ok_or_else(|| Error::other("not signed"))
    }

    pub fn run() -> Result<()> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let num = |s: &str| s.parse::<u64>().map_err(Error::other);
        match args.as_slice() {
            ["keygen", path] => {
                let mut seed = [0u8; 32];
                getrandom::fill(&mut seed).map_err(Error::other)?;
                new_file(path, 0o600, &(hex(&seed) + "\n"))?;
                let public = SigningKey::from_bytes(&seed).verifying_key();
                println!("{}", hex(public.as_bytes()));
                Ok(())
            }
            ["init", log] => new_file(log, 0o600, ""),
            ["serve", name, root, log, people, titles, socket] => {
                serve(Cell::open(name, root, log, people, titles)?, socket)
            }
            ["agree", key, cell, id, seq, exp] if valid_id(id) && valid_id(cell) => {
                let (id, seq, exp) = ((*id).to_owned(), num(seq)?, num(exp)?);
                let left = exp.saturating_sub(now()?);
                let what = format!("Cell {cell}: DELETE {id} for good, within {left} seconds.");
                confirm(&id, &what)?;
                let m = delete_message(cell, &Approval { id, seq, exp });
                println!("{}", hex(&secret(key)?.sign(&m).to_bytes()));
                Ok(())
            }
            ["withdraw", key, cell, id, seq, who] if valid_id(id) && valid_id(cell) => {
                let m = withdraw_message(cell, id, num(seq)?);
                let sig = secret(key)?.sign(&m).to_bytes();
                let cmd = Cmd::Withdraw((*id).into(), num(seq)?, (*who).into(), sig);
                println!("{}", render(&cmd));
                Ok(())
            }
            _ => Err(Error::other(
                "use: keygen SECRET | init LOG | serve CELL ROOT LOG PEOPLE TITLES SOCKET\n\
                 | agree SECRET CELL ID SEQ EXP | withdraw SECRET CELL ID SEQ NAME",
            )),
        }
    }
}

#[cfg(unix)]
fn main() -> std::io::Result<()> {
    unix::run()
}

#[cfg(not(unix))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("dos-cell serves a Unix socket only"))
}
