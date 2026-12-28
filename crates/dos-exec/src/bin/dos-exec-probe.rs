//! Test fixture for the OS boundary (`design/os-boundary.md`): performs one action given on
//! the command line and prints one line, `OK [detail]` or `ERR <errno>` (`ERR -1` when the
//! error has no OS code). The tests run it with and without the boundary.
//!
//! Actions: `write P`, `read P`, `open P`, `truncate P`, `env NAME`, `tcp ADDR`,
//! `abstract NAME`, `exec PROG [ARGS..]`, `copyexec SRC DST`, `ptrace PID`, `symlink TARGET LINK`,
//! `hardlink SRC DST`, `rename SRC DST`, `ids`, `unixconnect P`, `unixbind P`, `unixpair`,
//! `udp`, `inotify`, `fanotify`, `sleep SECS`, `kill PID`; agent mode: `raw` (a raw ICMP
//! socket), `euid` (`OK euid=N`), `tcpecho ADDR` (connect, send `ping`, print the reply line).
//! Off Linux: `write P`, `read P`, `tcp ADDR`, `sleep SECS`, `exec PROG [ARGS..]`.

#[cfg(target_os = "linux")]
mod imp {
    use std::io::{self, Write};
    use std::process::Command;
    use std::time::Duration;

    fn err(e: &io::Error) -> String {
        format!("ERR {}", e.raw_os_error().unwrap_or(-1))
    }

    fn nix_err(e: nix::errno::Errno) -> String {
        format!("ERR {}", e as i32)
    }

    fn write_to(p: &str) -> String {
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .and_then(|mut f| f.write_all(b"probe\n"))
        {
            Ok(()) => "OK".into(),
            Err(e) => err(&e),
        }
    }

    fn exec(prog: &str, args: &[String]) -> String {
        match Command::new(prog).args(args).output() {
            Ok(o) => format!("OK {}", String::from_utf8_lossy(&o.stdout).trim()),
            Err(e) => err(&e),
        }
    }

    pub fn run(args: &[String]) -> String {
        let a = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
        match a(0) {
            "write" => write_to(a(1)),
            "read" => match std::fs::read(a(1)) {
                Ok(_) => "OK".into(),
                Err(e) => err(&e),
            },
            "open" => match std::fs::File::open(a(1)) {
                Ok(_) => "OK".into(),
                Err(e) => err(&e),
            },
            "truncate" => match nix::unistd::truncate(a(1), 0) {
                Ok(()) => "OK".into(),
                Err(e) => nix_err(e),
            },
            "env" => match std::env::var_os(a(1)) {
                Some(_) => "OK SET".into(),
                None => "OK UNSET".into(),
            },
            "tcp" => match a(1).parse() {
                Ok(addr) => {
                    match std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
                        Ok(_) => "OK".into(),
                        Err(e) => err(&e),
                    }
                }
                Err(_) => "ERR -1".into(),
            },
            "abstract" => {
                use std::os::linux::net::SocketAddrExt;
                use std::os::unix::net::{SocketAddr, UnixStream};
                match SocketAddr::from_abstract_name(a(1).as_bytes())
                    .and_then(|s| UnixStream::connect_addr(&s))
                {
                    Ok(_) => "OK".into(),
                    Err(e) => err(&e),
                }
            }
            "exec" => exec(a(1), args.get(2..).unwrap_or(&[])),
            "copyexec" => {
                use std::os::unix::fs::PermissionsExt;
                let r = std::fs::copy(a(1), a(2)).and_then(|_| {
                    std::fs::set_permissions(a(2), std::fs::Permissions::from_mode(0o755))
                });
                match r {
                    Ok(()) => exec(a(2), &[]),
                    Err(e) => format!("{} (copy)", err(&e)),
                }
            }
            "ptrace" => match a(1).parse::<i32>() {
                Ok(pid) => {
                    let pid = nix::unistd::Pid::from_raw(pid);
                    match nix::sys::ptrace::attach(pid) {
                        Ok(()) => {
                            let _ = nix::sys::wait::waitpid(pid, None);
                            let _ = nix::sys::ptrace::detach(pid, None);
                            "OK".into()
                        }
                        Err(e) => nix_err(e),
                    }
                }
                Err(_) => "ERR -1".into(),
            },
            "symlink" => match std::os::unix::fs::symlink(a(1), a(2)) {
                Ok(()) => write_to(a(2)),
                Err(e) => format!("{} (symlink)", err(&e)),
            },
            "hardlink" => match std::fs::hard_link(a(1), a(2)) {
                Ok(()) => write_to(a(2)),
                Err(e) => err(&e),
            },
            "rename" => match std::fs::rename(a(1), a(2)) {
                Ok(()) => "OK".into(),
                Err(e) => err(&e),
            },
            "unixconnect" => match std::os::unix::net::UnixStream::connect(a(1)) {
                Ok(_) => "OK".into(),
                Err(e) => err(&e),
            },
            "unixbind" => match std::os::unix::net::UnixListener::bind(a(1)) {
                Ok(_) => "OK".into(),
                Err(e) => err(&e),
            },
            "unixpair" => match std::os::unix::net::UnixStream::pair() {
                Ok(_) => "OK".into(),
                Err(e) => err(&e),
            },
            "udp" => match std::net::UdpSocket::bind("127.0.0.1:0") {
                Ok(_) => "OK".into(),
                Err(e) => err(&e),
            },
            "inotify" => {
                use nix::sys::inotify::{InitFlags, Inotify};
                match Inotify::init(InitFlags::IN_CLOEXEC) {
                    Ok(_) => "OK".into(),
                    Err(e) => nix_err(e),
                }
            }
            "fanotify" => {
                use nix::sys::fanotify::{EventFFlags, Fanotify, InitFlags};
                match Fanotify::init(InitFlags::FAN_CLASS_NOTIF, EventFFlags::O_RDONLY) {
                    Ok(_) => "OK".into(),
                    Err(e) => nix_err(e),
                }
            }
            "sleep" => {
                std::thread::sleep(Duration::from_secs(a(1).parse().unwrap_or(1)));
                "OK".into()
            }
            "kill" => match a(1).parse::<i32>() {
                Ok(pid) => match nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGTERM,
                ) {
                    Ok(()) => "OK".into(),
                    Err(e) => nix_err(e),
                },
                Err(_) => "ERR -1".into(),
            },
            "raw" => {
                use nix::sys::socket::{AddressFamily, SockFlag, SockProtocol, SockType, socket};
                match socket(
                    AddressFamily::Inet,
                    SockType::Raw,
                    SockFlag::SOCK_CLOEXEC,
                    SockProtocol::Icmp,
                ) {
                    Ok(_) => "OK".into(),
                    Err(e) => nix_err(e),
                }
            }
            "euid" => format!("OK euid={}", nix::unistd::geteuid()),
            "tcpecho" => match a(1).parse() {
                Ok(addr) => {
                    use std::io::{BufRead, BufReader};
                    let r = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3))
                        .and_then(|mut s| {
                            s.set_read_timeout(Some(Duration::from_secs(5)))?;
                            s.write_all(b"ping\n")?;
                            let mut line = String::new();
                            BufReader::new(s).read_line(&mut line)?;
                            Ok(line)
                        });
                    match r {
                        Ok(l) => format!("OK {}", l.trim()),
                        Err(e) => err(&e),
                    }
                }
                Err(_) => "ERR -1".into(),
            },
            "ids" => {
                let groups = nix::unistd::getgroups()
                    .map(|g| {
                        g.iter()
                            .map(|x| x.as_raw().to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_else(|e| format!("err{}", e as i32));
                format!(
                    "OK uid={} gid={} groups={}",
                    nix::unistd::getuid(),
                    nix::unistd::getgid(),
                    groups
                )
            }
            _ => "ERR -1 unknown action".into(),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(target_os = "linux")]
    let line = imp::run(&args);
    #[cfg(not(target_os = "linux"))]
    let line = {
        let e = |e: std::io::Error| format!("ERR {}", e.raw_os_error().unwrap_or(-1));
        match (args.first().map(String::as_str), args.get(1)) {
            (Some("write"), Some(p)) => std::fs::write(p, b"probe\n")
                .map(|()| "OK".to_owned())
                .unwrap_or_else(e),
            (Some("read"), Some(p)) => std::fs::read(p)
                .map(|_| "OK".to_owned())
                .unwrap_or_else(e),
            (Some("tcp"), Some(a)) => match a.parse() {
                Ok(addr) => std::net::TcpStream::connect_timeout(
                    &addr,
                    std::time::Duration::from_secs(3),
                )
                .map(|_| "OK".to_owned())
                .unwrap_or_else(e),
                Err(_) => "ERR -1".to_owned(),
            },
            (Some("sleep"), Some(n)) => {
                std::thread::sleep(std::time::Duration::from_secs(n.parse().unwrap_or(1)));
                "OK".to_owned()
            }
            (Some("exec"), Some(p)) => {
                match std::process::Command::new(p)
                    .args(args.get(2..).unwrap_or(&[]))
                    .output()
                {
                    Ok(o) => format!(
                        "OK {} {}",
                        o.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&o.stdout).trim()
                    ),
                    Err(x) => e(x),
                }
            }
            _ => "ERR -1 unsupported action".to_owned(),
        }
    };
    println!("{line}");
}
