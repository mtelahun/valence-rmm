//! Throwaway prototype of Console Takeover. `service` runs as SYSTEM, asks and starts `helper` as
//! the signed-in person; the helper shows the banner, captures, speaks RFB and types.
#[cfg(windows)]
mod helper;
#[cfg(windows)]
mod service;

use std::io::{self, Read, Write};

pub const MAX: usize = 64 * 1024;

pub fn write_frame(w: &mut impl Write, kind: u8, data: &[u8]) -> io::Result<()> {
    let mut b = Vec::with_capacity(5 + data.len());
    b.push(kind);
    b.extend((data.len() as u32).to_be_bytes());
    b.extend(data);
    w.write_all(&b)?;
    w.flush()
}

pub fn read_frame(r: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0; 5];
    r.read_exact(&mut head)?;
    let len = u32::from_be_bytes(head[1..].try_into().unwrap()) as usize;
    if len > MAX {
        return Err(io::Error::other("frame too long"));
    }
    let mut data = vec![0; len];
    r.read_exact(&mut data)?;
    Ok((head[0], data))
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("service") => service::dispatch(),
        Some("helper") => helper::run(),
        // Whether capture works at all in this session.
        Some("selftest") => helper::selftest(),
        _ => anyhow::bail!("service <host:port> | helper | selftest"),
    }
}

#[cfg(not(windows))]
fn main() {}
