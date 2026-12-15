//! Helpers shared by the integration tests.

use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicU32, Ordering};

/// The lowest port a stand-in takes below the kernel's ephemeral range.
const FLOOR: u32 = 10_000;

/// A loopback listener for a stand-in server of the test itself (a
/// gateway, an upstream proxy, a port to hand to the program).
///
/// The program picks its proxy port by binding port 0 and releasing it;
/// its background proxy binds that port a moment later. A stand-in bound
/// to port 0 in that window can be given the very same port, and the
/// proxy then cannot start (or the program's probes reach the stand-in).
/// Where the ephemeral range is known (Linux), stand-ins take ports below
/// it, which a port-0 bind never returns; elsewhere port 0, without that
/// guarantee.
pub fn loopback_listener() -> TcpListener {
    listener_on(Ipv4Addr::LOCALHOST)
}

/// [`loopback_listener`] on `address`.
pub fn listener_on(address: Ipv4Addr) -> TcpListener {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let Some(low) = ephemeral_low() else {
        return TcpListener::bind((address, 0)).unwrap();
    };
    assert!(
        low > FLOOR + 1_000,
        "the ephemeral range starts at {low}: no room below it for stand-ins"
    );
    let span = low - FLOOR;
    let start = std::process::id().wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed) * 7);
    let mut last = None;
    for step in 0..span {
        let port = FLOOR + start.wrapping_add(step) % span;
        match TcpListener::bind((address, port as u16)) {
            Ok(listener) => return listener,
            Err(error) => last = Some(error),
        }
    }
    panic!("no free port in {FLOOR}..{low}: {last:?}");
}

/// The low end of the kernel's ephemeral port range (Linux).
fn ephemeral_low() -> Option<u32> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .expect("the ephemeral port range");
    let low = range
        .split_whitespace()
        .next()
        .expect("the ephemeral port range");
    Some(low.parse().expect("the ephemeral port range"))
}
