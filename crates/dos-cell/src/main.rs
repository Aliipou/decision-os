//! The shell around the core: one socket in, one directory out, one append-only log.
//!
//! The log is the only state. Each entry is the signed command that spent a number, so the log
//! proves itself, and writing the entry is what spends it. The entry is on disk BEFORE the file
//! is deleted: a crash can lose a deletion, never repeat one. One process per log: `serve` holds
//! an exclusive lock on it (A-ONE-KERNEL in `formal/cell/Cell.lean`).
#[cfg(unix)]
mod unix {
    use dos_cell::{Approval, Cmd, MAX_LINE, Sig, TTL, Titles, allowed, consented};
    use dos_cell::{NOBODY, withdraw_message};
    use dos_cell::{delete_message, hex, load, parse, render, signed, unhex, valid_id};
    use ed25519_dalek::{Signer, SigningKey};
    use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
    use rustix::fs::{chmodat, flock, fstat, fsync, open, openat, statat, unlinkat};
    use rustix::io::Errno;
    use rustix::net::RecvFlags;
    use std::collections::BTreeMap;
    use std::fs::{self, File, OpenOptions};
    use std::io::{Error, ErrorKind, Read, Result, Write};
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::mpsc::{Sender, channel};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    /// Time a client has to send its line, and again to take the whole reply.
    const DEADLINE: Duration = Duration::from_secs(2);
    /// Clients being read or answered at once, in all, and per user (peer uid).
    const PLACES: usize = 128;
    const PER_USER: usize = 32;

    struct Cell {
        name: String,
        titles: Titles,
        /// The ROOT directory checked at start, used through this handle from then on.
        root: OwnedFd,
        /// Locked for the life of the process: this cell is the log's only writer.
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
    /// swap an entry between a check and its use. The last part of the path is opened from its
    /// parent, so a trailing slash cannot make the kernel follow a symlink there.
    fn own_dir(path: &Path) -> Result<OwnedFd> {
        let why = |e: &dyn std::fmt::Display| Error::other(format!("{}: {e}", path.display()));
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir = match path.file_name() {
            Some(name) => {
                let up = path.parent().filter(|p| !p.as_os_str().is_empty());
                let up_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
                let up = open(up.unwrap_or(Path::new(".")), up_flags, Mode::empty());
                openat(&up.map_err(|e| why(&e))?, name, flags, Mode::empty())
            }
            None => open(path, flags, Mode::empty()), // `/`, `.` or `..`: never a symlink
        };
        let dir = dir.map_err(|e| why(&e))?;
        let st = fstat(&dir)?;
        if st.st_uid != rustix::process::geteuid().as_raw() {
            return Err(why(&"not owned by the cell's user"));
        }
        if st.st_mode & 0o022 != 0 {
            return Err(why(&"group or others can write in it"));
        }
        Ok(dir)
    }

    /// One cell per log (assumption A-ONE-KERNEL of `formal/cell/Cell.lean`): an exclusive lock,
    /// taken before the log is read and held until the process ends. Waits 2 s for a cell that
    /// is just stopping, then refuses to start.
    fn lock_log(log: &File) -> Result<()> {
        let end = Instant::now() + DEADLINE;
        loop {
            match flock(log, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(()),
                Err(Errno::AGAIN) if Instant::now() < end => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(Error::other(format!("the log is in use: {e}"))),
            }
        }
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
            lock_log(&file)?;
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

        /// The log's length on disk, which must lie in `lo..=hi`: anything else means somebody
        /// else wrote to it, and then the cell cannot know what it says (Err stops the cell).
        fn size_within(&self, lo: u64, hi: u64) -> Result<()> {
            let size = self.log.metadata()?.len();
            if (lo..=hi).contains(&size) {
                Ok(())
            } else {
                Err(Error::other("the log changed behind the cell's back"))
            }
        }

        /// Write the entry that spends the number; true once it is on disk. A failed write is
        /// cut back to the last whole entry, so the number stays unspent here as it would after
        /// a restart, and the next entry starts on a clean line. If the log cannot be cut back,
        /// or is not as this cell left it, that error stops the cell: it never cuts back over
        /// bytes it did not write.
        fn spend(&mut self, id: &str, cmd: &Cmd) -> Result<bool> {
            let line = render(cmd) + "\n";
            let n = u64::try_from(line.len()).map_err(Error::other)?;
            self.size_within(self.len, self.len)?;
            if let Err(e) = self.append(line.as_bytes()) {
                eprintln!("dos-cell: log write failed, cutting back: {e}");
                self.size_within(self.len, self.len + n)?;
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
            // Through the checked directory's handle, never the ROOT path again; "deleted" only
            // once the directory is on disk without it.
            let gone = unlinkat(&self.root, a.id.as_str(), AtFlags::empty())
                .and_then(|()| fsync(&self.root));
            if let Err(e) = gone {
                eprintln!("dos-cell: {}: {e}", a.id); // spent, not confirmed: like a crash here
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
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let want: usize = std::env::var(var)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        CALLS.fetch_add(1, Ordering::SeqCst) < want
    }

    /// One line, at most `MAX_LINE` bytes, within `DEADLINE` of the first byte asked for.
    fn read_line(s: &mut UnixStream) -> Result<Vec<u8>> {
        let end = Instant::now() + DEADLINE;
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

    /// The whole reply within `DEADLINE`: one deadline for all of it, not one per `write`.
    fn write_all_by(s: &mut UnixStream, mut bytes: &[u8]) -> Result<()> {
        let end = Instant::now() + DEADLINE;
        while !bytes.is_empty() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::other("too slow"));
            }
            s.set_write_timeout(Some(left))?;
            let n = s.write(bytes)?;
            if n == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            bytes = bytes.get(n..).unwrap_or_default();
        }
        Ok(())
    }

    /// Bind the socket in a directory only the cell's user can change. A stale socket there is
    /// replaced; a live one (a connect succeeds), or anything else at that name, stops the start.
    fn listen(socket: &str) -> Result<UnixListener> {
        let path = Path::new(socket);
        let name = path
            .file_name()
            .ok_or_else(|| Error::other("bad socket path"))?;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let dir = own_dir(parent.unwrap_or(Path::new(".")))?;
        match statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if file_type(&st) == FileType::Socket => match UnixStream::connect(path) {
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    unlinkat(&dir, name, AtFlags::empty())?;
                }
                Ok(_) => return Err(Error::other(format!("{socket}: a cell serves there"))),
                Err(e) => return Err(Error::other(format!("{socket}: {e}"))),
            },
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

    /// A client being read or answered.
    struct Place {
        user: u32,
        /// Its whole line has arrived.
        sent: bool,
        /// A second handle on its socket, to close it from outside.
        stream: UnixStream,
    }

    /// Every new client gets a place. If its user already has `PER_USER`, or all `PLACES` are
    /// taken, a place is freed first: of that user, or else of the user holding the most, the
    /// oldest client that has not sent its whole line yet, or if there is none, the oldest. So
    /// a user's clients only ever push out that user's own clients, or those of a user holding
    /// at least as many places.
    #[derive(Default)]
    struct Places {
        next: u64,
        open: BTreeMap<u64, Place>,
    }

    impl Places {
        fn admit(&mut self, user: u32, sent: bool, stream: UnixStream) -> u64 {
            let mine = self.open.values().filter(|p| p.user == user).count();
            if mine >= PER_USER {
                self.free_one(user);
            } else if self.open.len() >= PLACES {
                let mut count: BTreeMap<u32, usize> = BTreeMap::new();
                for p in self.open.values() {
                    *count.entry(p.user).or_insert(0) += 1;
                }
                if let Some((most, _)) = count.into_iter().max_by_key(|(_, n)| *n) {
                    self.free_one(most);
                }
            }
            let id = self.next;
            self.next += 1;
            self.open.insert(id, Place { user, sent, stream });
            id
        }

        fn free_one(&mut self, user: u32) {
            let oldest = self.open.iter().filter(|(_, p)| p.user == user);
            let pick = oldest
                .min_by_key(|(id, p)| (p.sent, **id))
                .map(|(id, _)| *id);
            if let Some(p) = pick.and_then(|id| self.open.remove(&id)) {
                let _ = p.stream.shutdown(Shutdown::Both); // its thread sees the end at once
            }
        }
    }

    type Shared = Arc<Mutex<Places>>;

    fn places(p: &Shared) -> MutexGuard<'_, Places> {
        p.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The peer's user id where the kernel says it; elsewhere all clients share one user.
    fn peer_user(s: &UnixStream) -> u32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Ok(c) = rustix::net::sockopt::socket_peercred(s) {
            return c.uid.as_raw();
        }
        let _ = s;
        u32::MAX
    }

    /// Whether the whole line is already waiting in the socket (looked at, not taken).
    fn line_waiting(s: &UnixStream) -> bool {
        let mut buf = [0u8; MAX_LINE + 1];
        let flags = RecvFlags::PEEK | RecvFlags::DONTWAIT;
        let n = rustix::net::recv(s, buf.as_mut_slice(), flags).map_or(0, |(n, _)| n);
        buf.get(..n).is_some_and(|b| b.contains(&b'\n'))
    }

    type Job = (u64, Vec<u8>, Sender<String>);

    /// Clients are read and answered on their own short-lived threads, so a slow one holds up
    /// nobody else. Commands still run one at a time, in arrival order, on this one thread: one
    /// writer, one log order. Returns only when the cell must stop.
    fn serve(mut cell: Cell, socket: &str) -> Result<()> {
        let l = listen(socket)?;
        let (tx, rx) = channel::<Job>();
        let open = Shared::default();
        let shared = Arc::clone(&open);
        thread::Builder::new()
            .name("accept".into())
            .spawn(move || accept(&l, &tx, &shared))?;
        for (id, line, back) in rx {
            if !places(&open).open.contains_key(&id) {
                continue; // closed while it waited: nobody to answer
            }
            let reply = cell.answer(&line)?;
            let _ = back.send(reply); // the client may be gone; nothing depends on it
        }
        Err(Error::other("the listener stopped"))
    }

    fn accept(l: &UnixListener, core: &Sender<Job>, open: &Shared) {
        for s in l.incoming() {
            let Ok(s) = s else {
                thread::sleep(Duration::from_millis(10)); // e.g. out of descriptors: retry
                continue;
            };
            let Ok(handle) = s.try_clone() else { continue };
            let (user, sent) = (peer_user(&s), line_waiting(&s));
            let id = places(open).admit(user, sent, handle);
            let (core, open2) = (core.clone(), Arc::clone(open));
            let spawned = thread::Builder::new().spawn(move || client(id, s, &core, &open2));
            if spawned.is_err() {
                places(open).open.remove(&id);
            }
        }
    }

    fn client(id: u64, mut s: UnixStream, core: &Sender<Job>, open: &Shared) {
        let reply = match read_line(&mut s) {
            Ok(line) => {
                if let Some(p) = places(open).open.get_mut(&id) {
                    p.sent = true;
                }
                let (back, answer) = channel();
                if core.send((id, line, back)).is_ok() {
                    answer.recv().ok()
                } else {
                    None
                }
            }
            Err(_) => Some("no\n".into()),
        };
        if let Some(reply) = reply {
            let _ = write_all_by(&mut s, reply.as_bytes()); // the agent may be gone
        }
        places(open).open.remove(&id);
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
                let t = now()?;
                // The kernel honours an approval only from TTL before its expiry until it: a
                // longer one would lie dormant and come alive later, so it is not signed.
                if exp <= t || exp > t.saturating_add(TTL) {
                    return Err(Error::other(format!(
                        "EXP must be within the next {TTL} seconds"
                    )));
                }
                let left = exp - t;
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
