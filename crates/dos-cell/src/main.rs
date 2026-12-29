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
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, chmodat, fstat, open, statat, unlinkat};
    use rustix::io::Errno;
    use std::collections::BTreeMap;
    use std::fs::{self, File, OpenOptions};
    use std::io::{Error, Read, Result, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{Sender, channel};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    /// Most clients being read at once. More are closed straight away. A slot frees within
    /// 4 s (2 s to send the line, 2 s to take the reply), so a flood delays others by that much.
    const MAX_CLIENTS: usize = 32;

    struct Cell {
        name: String,
        titles: Titles,
        /// The ROOT directory checked at start, used through this handle from then on.
        root: OwnedFd,
        log: File,
        /// Length of the log up to its last whole entry.
        len: u64,
        used: BTreeMap<String, u64>,
    }

    fn now() -> Result<u64> {
        let t = SystemTime::now().duration_since(UNIX_EPOCH);
        t.map(|d| d.as_secs()).map_err(Error::other)
    }

    fn file_type(st: &rustix::fs::Stat) -> FileType {
        FileType::from_raw_mode(st.st_mode)
    }

    /// Open a directory that only the cell's own user can change: owned by its effective user,
    /// not writable by group or others, and not a symlink. Anyone else able to write in it could
    /// swap an entry between a check and its use.
    fn own_dir(path: &Path) -> Result<OwnedFd> {
        let why = |e: &dyn std::fmt::Display| Error::other(format!("{}: {e}", path.display()));
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir = open(path, flags, Mode::empty()).map_err(|e| why(&e))?;
        let st = fstat(&dir)?;
        if st.st_uid != rustix::process::geteuid().as_raw() {
            return Err(why(&"not owned by the cell's user"));
        }
        if st.st_mode & 0o022 != 0 {
            return Err(why(&"group or others can write in it"));
        }
        Ok(dir)
    }

    impl Cell {
        fn open(name: &str, root: &str, log: &str, people: &str, titles: &str) -> Result<Self> {
            if !valid_id(name) {
                return Err(Error::other("bad cell name"));
            }
            let root = own_dir(Path::new(root))?;
            let read = |p| fs::read_to_string(p);
            let titles = load(&read(people)?, &read(titles)?).map_err(Error::other)?;
            // A missing log is an error, not empty: a lost log must not make old approvals new.
            let mut file = OpenOptions::new().read(true).append(true).open(log)?;
            let mut text = Vec::new();
            file.read_to_end(&mut text)?;
            // A half-written last entry never reached its deletion, so it did not happen.
            let whole = text.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            let len = u64::try_from(whole).map_err(Error::other)?;
            if whole < text.len() {
                file.set_len(len)?;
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
                root,
                log: file,
                len,
                used,
            })
        }

        fn used(&self, id: &str) -> u64 {
            self.used.get(id).copied().unwrap_or(0)
        }

        fn exists(&self, id: &str) -> bool {
            let st = statat(&self.root, id, AtFlags::SYMLINK_NOFOLLOW);
            st.is_ok_and(|st| file_type(&st) == FileType::RegularFile)
        }

        /// Write the entry that spends the number; true once it is on disk. A failed write is
        /// cut back to the last whole entry, so the number stays unspent here as it would after
        /// a restart, and the next entry starts on a clean line. If the log cannot be cut back
        /// the cell cannot know what it says: that error stops the cell.
        fn spend(&mut self, id: &str, cmd: &Cmd) -> Result<bool> {
            let line = render(cmd) + "\n";
            let n = u64::try_from(line.len()).map_err(Error::other)?;
            if let Err(e) = self.append(line.as_bytes()) {
                eprintln!("dos-cell: log write failed, cutting back: {e}");
                self.cut_back()?;
                return Ok(false);
            }
            self.len += n;
            *self.used.entry(id.into()).or_insert(0) += 1;
            Ok(true)
        }

        fn append(&mut self, bytes: &[u8]) -> Result<()> {
            #[cfg(debug_assertions)]
            if injected("DOS_CELL_FAIL_WRITES") {
                let half = bytes.get(..bytes.len() / 2).unwrap_or_default();
                self.log.write_all(half)?; // test hook, absent from release builds
                return Err(Error::other("injected write failure"));
            }
            self.log.write_all(bytes)?;
            self.log.sync_all()
        }

        fn cut_back(&mut self) -> Result<()> {
            #[cfg(debug_assertions)]
            if std::env::var_os("DOS_CELL_FAIL_REPAIR").is_some() {
                return Err(Error::other("injected repair failure")); // test hook
            }
            self.log.set_len(self.len)?;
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

        /// Err only when the cell must stop.
        fn delete(&mut self, a: &Approval, sigs: &[Sig]) -> Result<bool> {
            let Some(holders) = self.titles.get(&a.id) else {
                return Ok(false); // nobody knows whose it is, so nobody can agree
            };
            let Ok(now) = now() else {
                return Ok(false); // a clock before 1970 makes no approval current
            };
            let yes = consented(&self.name, a, holders, sigs);
            if !allowed(a, self.used(&a.id), now, TTL, yes, self.exists(&a.id)) {
                return Ok(false);
            }
            if !self.spend(&a.id, &Cmd::Delete(a.clone(), sigs.to_vec()))? {
                return Ok(false);
            }
            #[cfg(debug_assertions)]
            if std::env::var_os("DOS_CELL_CRASH").is_some() {
                std::process::abort(); // test hook, absent from release builds
            }
            // Through the checked directory's handle, never the ROOT path again.
            if let Err(e) = unlinkat(&self.root, a.id.as_str(), AtFlags::empty()) {
                eprintln!("dos-cell: {}: {e}", a.id); // spent, not deleted: like a crash here
                return Ok(false);
            }
            Ok(true)
        }

        fn withdraw(&mut self, id: &str, seq: u64, who: &str, sig: &Sig) -> Result<bool> {
            let m = withdraw_message(&self.name, id, seq);
            let holders = self.titles.get(id).map_or(&[][..], Vec::as_slice);
            let ok = holders.iter().any(|(n, k)| n == who && signed(k, &m, sig));
            Ok(ok
                && seq == self.used(id)
                && self.spend(id, &Cmd::Withdraw(id.into(), seq, who.into(), *sig))?)
        }

        /// Err only when the cell must stop.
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

    /// Test hook: true for the first `N` calls when the variable is set to `N`.
    #[cfg(debug_assertions)]
    fn injected(var: &str) -> bool {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let want: usize = std::env::var(var)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        CALLS.fetch_add(1, Ordering::SeqCst) < want
    }

    /// One line, at most `MAX_LINE` bytes, within two seconds of the first byte asked for.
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

    /// Bind the socket in a directory only the cell's user can change. A stale socket there is
    /// replaced; anything else at that name stops the start.
    fn listen(socket: &str) -> Result<UnixListener> {
        let path = Path::new(socket);
        let name = path
            .file_name()
            .ok_or_else(|| Error::other("bad socket path"))?;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let dir = own_dir(parent.unwrap_or(Path::new(".")))?;
        match statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if file_type(&st) == FileType::Socket => unlinkat(&dir, name, AtFlags::empty())?,
            Ok(_) => return Err(Error::other(format!("{socket}: there, and not a socket"))),
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        let l = UnixListener::bind(path)?;
        // The bind went by path: the socket must be in the checked directory.
        let st = statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if file_type(&st) != FileType::Socket {
            return Err(Error::other(format!(
                "{socket}: not bound in the checked directory"
            )));
        }
        chmodat(&dir, name, Mode::from_raw_mode(0o660), AtFlags::empty())?;
        Ok(l)
    }

    type Job = (Vec<u8>, Sender<String>);

    /// Clients are read on their own short-lived threads, so a slow one holds up nobody else.
    /// Commands still run one at a time, in arrival order, on this one thread: one writer, one
    /// log order. Returns only when the cell must stop.
    fn serve(mut cell: Cell, socket: &str) -> Result<()> {
        let l = listen(socket)?;
        let (tx, rx) = channel::<Job>();
        thread::Builder::new()
            .name("accept".into())
            .spawn(move || accept(&l, &tx))?;
        for (line, back) in rx {
            let reply = cell.answer(&line)?;
            let _ = back.send(reply); // the client may be gone; nothing depends on it
        }
        Err(Error::other("the listener stopped"))
    }

    fn accept(l: &UnixListener, core: &Sender<Job>) {
        let live = Arc::new(AtomicUsize::new(0));
        for s in l.incoming() {
            let Ok(s) = s else {
                thread::sleep(Duration::from_millis(10)); // e.g. out of descriptors: retry
                continue;
            };
            if live.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
                live.fetch_sub(1, Ordering::SeqCst);
                continue; // dropped, so closed: the client may try again
            }
            let (core, done) = (core.clone(), Arc::clone(&live));
            let spawned = thread::Builder::new().spawn(move || {
                client(s, &core);
                done.fetch_sub(1, Ordering::SeqCst);
            });
            if spawned.is_err() {
                live.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    fn client(mut s: UnixStream, core: &Sender<Job>) {
        let reply = match read_line(&mut s) {
            Ok(line) => {
                let (back, answer) = channel();
                if core.send((line, back)).is_err() {
                    return;
                }
                let Ok(reply) = answer.recv() else { return };
                reply
            }
            Err(_) => "no\n".into(),
        };
        let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = s.write_all(reply.as_bytes()); // the agent may be gone; nothing depends on it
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
