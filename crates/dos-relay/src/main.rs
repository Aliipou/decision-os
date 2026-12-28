//! `dos-relay (--unix PATH | --tcp 127.0.0.1:PORT)`: MCP on stdio, keyd frames on the socket.
#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut client = match args.as_slice() {
        [flag, addr] if flag == "--tcp" => dos_relay::Client::tcp(addr.clone()),
        #[cfg(unix)]
        [flag, path] if flag == "--unix" => dos_relay::Client::unix(path.into()),
        _ => {
            eprintln!("usage: dos-relay (--unix PATH | --tcp 127.0.0.1:PORT)");
            std::process::exit(2);
        }
    };
    dos_relay::run(&mut client, std::io::stdin(), std::io::stdout());
}
