//! Datagram-socket adapter for the sealed node UDP link.
//!
//! [`crate::link::LinkTransport`] is the network hook used by [`NodeLink`].
//! This module supplies a small platform-neutral socket trait
//! ([`DatagramSocket`]) and [`UdpTransport`], which adapts any non-blocking
//! datagram socket (a fake/loopback socket in host tests, or a Wi-Fi/UDP
//! socket driver on ESP32) to that trait.
//!
//! Exact trait semantics are preserved:
//!
//! * [`LinkTransport::send`] sends one exact [`DATAGRAM_SIZE`] (512) byte
//!   datagram. A socket failure/queue-full result returns `false` and is
//!   counted in [`TransportStats::send_errors`]; the caller (`NodeLink`)
//!   counts its own `send_errors`.
//! * [`LinkTransport::recv`] is non-blocking and drains **at most one**
//!   datagram per call into the 513-byte output buffer:
//!   - exactly 512 bytes → `Some(512)` (authenticated by
//!     [`NodeLink`](crate::link::NodeLink) via [`Channel::open`](crate::udp::Channel::open)),
//!   - shorter datagram (`< 512`) → `Some(n)` and counted as
//!     [`TransportStats::short`],
//!   - oversized datagram (`> 512`) → copied up to 513 bytes, returned as
//!     `Some(513)` and counted as [`TransportStats::oversized`] (the extra
//!     byte makes the wrong length observable to `NodeLink`),
//!   - zero-length datagram → `Some(0)` (counted as `short`),
//!   - no datagram ready → `None` (never blocks).
//!
//!   Any non-512 result is passed through to `NodeLink`, which rejects it via
//!   `Channel::open` → `UdpError::WrongSize` and increments its `bad` counter;
//!   it can never refresh `HB` or inject an authenticated packet.
//!   [`TransportStats::wrong_len`] gives a transport-level count alongside
//!   `NodeLink::stats().bad`.
//!
//! No session keys, server address, SSID or password live here: the caller
//! constructs [`Channel`](crate::udp::Channel) / [`NodeLink`] from the
//! handshake and passes only the socket. No `unsafe`, no allocator, no `std`
//! outside host tests.

use crate::link::LinkTransport;
use crate::udp::DATAGRAM_SIZE;

/// Receive buffer size used by `LinkTransport` and [`UdpTransport`]:
/// one byte larger than a sealed datagram so an oversized datagram is
/// observable as length 513 instead of silently looking like 512 bytes.
pub const RECV_BUF_SIZE: usize = DATAGRAM_SIZE + 1;

/// Transport-level counters (independent of [`NodeLink`](crate::link::NodeLink)
/// stats; `NodeLink` owns its own link/accepted/dropped counters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportStats {
    /// Exact 512-byte datagrams accepted by the socket for sending.
    pub sent: u64,
    /// `send` calls refused/failed by the socket.
    pub send_errors: u64,
    /// Datagrams received from the socket (including wrong-length ones).
    pub received: u64,
    /// Received datagrams that were exactly 512 bytes.
    pub valid_len: u64,
    /// Received datagrams shorter than 512 bytes (including 0 bytes).
    pub short: u64,
    /// Received datagrams larger than 512 bytes (truncated to the 513-byte
    /// receive buffer and marked oversized).
    pub oversized: u64,
    /// Total wrong-length datagrams (`short + oversized`).
    pub wrong_len: u64,
}

/// Minimal non-blocking datagram socket interface.
///
/// Implementations own the peer address / session binding; the sealed-UDP
/// layer only ever sees exact 512-byte datagrams.
pub trait DatagramSocket {
    /// Send one exact 512-byte datagram. Must be non-blocking; return `false`
    /// if the socket is not connected/ready or the queue is full.
    fn send_datagram(&mut self, datagram: &[u8; DATAGRAM_SIZE]) -> bool;

    /// Non-blocking receive of at most one datagram into `out` (513 bytes).
    ///
    /// Copies up to `out.len()` bytes and returns the number copied. An
    /// oversized datagram must return `out.len()` (513) so the caller can
    /// observe/truncate it; an empty datagram returns `Some(0)`; no datagram
    /// ready returns `None`. Must never block.
    fn recv_datagram(&mut self, out: &mut [u8; RECV_BUF_SIZE]) -> Option<usize>;
}

/// Socket that is never connected: sends fail, nothing is received
/// (mirror of [`NullTransport`](crate::link::NullTransport)).
#[derive(Clone, Copy, Debug, Default)]
pub struct NullSocket;

impl DatagramSocket for NullSocket {
    fn send_datagram(&mut self, _datagram: &[u8; DATAGRAM_SIZE]) -> bool {
        false
    }

    fn recv_datagram(&mut self, _out: &mut [u8; RECV_BUF_SIZE]) -> Option<usize> {
        None
    }
}

/// Adapts a [`DatagramSocket`] to [`LinkTransport`].
///
/// Keeps the socket plus transport-level counters. Build it around a fake or
/// loopback socket in host tests, or around the ESP32 Wi-Fi/UDP socket on the
/// device.
pub struct UdpTransport<S> {
    socket: S,
    stats: TransportStats,
}

impl<S> UdpTransport<S> {
    /// Wrap `socket` with zeroed counters.
    pub const fn new(socket: S) -> Self {
        Self {
            socket,
            stats: TransportStats {
                sent: 0,
                send_errors: 0,
                received: 0,
                valid_len: 0,
                short: 0,
                oversized: 0,
                wrong_len: 0,
            },
        }
    }

    /// Borrow the underlying socket.
    pub const fn socket(&self) -> &S {
        &self.socket
    }

    /// Mutably borrow the underlying socket.
    pub fn socket_mut(&mut self) -> &mut S {
        &mut self.socket
    }

    /// Consume the adapter and return the socket.
    pub fn into_inner(self) -> S {
        self.socket
    }

    /// Snapshot of transport-level counters.
    pub const fn stats(&self) -> TransportStats {
        self.stats
    }
}

impl<S: DatagramSocket> LinkTransport for UdpTransport<S> {
    fn send(&mut self, datagram: &[u8; DATAGRAM_SIZE]) -> bool {
        if self.socket.send_datagram(datagram) {
            self.stats.sent = self.stats.sent.wrapping_add(1);
            true
        } else {
            self.stats.send_errors = self.stats.send_errors.wrapping_add(1);
            false
        }
    }

    fn recv(&mut self, out: &mut [u8; RECV_BUF_SIZE]) -> Option<usize> {
        let n = self.socket.recv_datagram(out)?.min(RECV_BUF_SIZE);
        self.stats.received = self.stats.received.wrapping_add(1);
        if n == DATAGRAM_SIZE {
            self.stats.valid_len = self.stats.valid_len.wrapping_add(1);
        } else {
            self.stats.wrong_len = self.stats.wrong_len.wrapping_add(1);
            if n > DATAGRAM_SIZE {
                self.stats.oversized = self.stats.oversized.wrapping_add(1);
            } else {
                self.stats.short = self.stats.short.wrapping_add(1);
            }
        }
        Some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::derive_udp_keys;
    use crate::kdf::derive_udp_keys_server;
    use crate::link::{LinkParams, NodeLink};
    use crate::udp::{Channel, PacketType, MAX_PAYLOAD};
    use std::collections::VecDeque;
    use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
    use std::time::{Duration, Instant};

    const SID: [u8; 8] = *b"QSLIMS01";
    const SESSION_KEY: [u8; 32] = [0x5A; 32];

    fn node_channel() -> Channel {
        let (c2s, s2c) = derive_udp_keys(&SESSION_KEY);
        Channel::new(SID, c2s, s2c)
    }

    fn server_channel() -> Channel {
        let (s2c, c2s) = derive_udp_keys_server(&SESSION_KEY);
        Channel::new(SID, s2c, c2s)
    }

    struct FakeSocket {
        inbox: VecDeque<Vec<u8>>,
        outbox: Vec<[u8; DATAGRAM_SIZE]>,
        fail_send: bool,
    }

    impl FakeSocket {
        fn new() -> Self {
            Self {
                inbox: VecDeque::new(),
                outbox: Vec::new(),
                fail_send: false,
            }
        }

        fn push(&mut self, dg: &[u8]) {
            self.inbox.push_back(dg.to_vec());
        }
    }

    impl DatagramSocket for FakeSocket {
        fn send_datagram(&mut self, datagram: &[u8; DATAGRAM_SIZE]) -> bool {
            if self.fail_send {
                return false;
            }
            self.outbox.push(*datagram);
            true
        }

        fn recv_datagram(&mut self, out: &mut [u8; RECV_BUF_SIZE]) -> Option<usize> {
            let dg = self.inbox.pop_front()?;
            let n = dg.len().min(out.len());
            out[..n].copy_from_slice(&dg[..n]);
            Some(n)
        }
    }

    #[test]
    fn transport_heartbeat_ack_hb_and_exact_datagram_size() {
        let params = LinkParams {
            heartbeat_ms: 1_000,
            chaff_pct: 0,
        };
        let mut link = NodeLink::new(node_channel(), params, 1).unwrap();
        let mut transport = UdpTransport::new(FakeSocket::new());
        let mut server = server_channel();
        let mut payload = [0u8; MAX_PAYLOAD];

        // Offline until a real authenticated ack passes through the adapter.
        assert_eq!(link.heartbeat_lost(0), None);
        assert_eq!(transport.stats(), TransportStats::default());

        // tick(0) sends a heartbeat through UdpTransport exactly once.
        link.tick(&mut transport, 0);
        assert_eq!(link.stats().heartbeats_sent, 1);
        assert_eq!(transport.stats().sent, 1);
        assert_eq!(transport.stats().send_errors, 0);
        assert_eq!(transport.socket().outbox.len(), 1);

        // Wire bytes are exactly one 512-byte sealed datagram.
        let sent = transport.socket().outbox[0];
        assert_eq!(sent.len(), DATAGRAM_SIZE);
        let (typ, n) = server.open(&sent, &mut payload).unwrap();
        assert_eq!(typ, PacketType::Heartbeat);
        assert_eq!(n, 16);
        assert_eq!(u64::from_be_bytes(payload[..8].try_into().unwrap()), 0);
        assert_eq!(u64::from_be_bytes(payload[8..16].try_into().unwrap()), 1);
        assert_eq!(link.heartbeat_lost(10), None);

        // Server ack travels back through the same adapter.
        let mut ack = [0u8; DATAGRAM_SIZE];
        server
            .seal(PacketType::HeartbeatAck, &payload[..16], &mut ack)
            .unwrap();
        assert_eq!(ack.len(), DATAGRAM_SIZE);
        transport.socket_mut().push(&ack);
        link.tick(&mut transport, 50);
        assert_eq!(transport.stats().received, 1);
        assert_eq!(transport.stats().valid_len, 1);
        assert_eq!(transport.stats().wrong_len, 0);
        assert_eq!(link.stats().acks, 1);
        assert_eq!(link.stats().bad, 0);
        assert_eq!(link.heartbeat_lost(50), Some(0));
        let st = link.status(50);
        assert_eq!(st.last_ack_ms, Some(50));
        assert_eq!(st.rtt_ms, Some(50));

        // 30 s after the authenticated ack: HB = 3000 fixed-point (rule R9).
        assert_eq!(link.heartbeat_lost(30_050), Some(3000));

        // Replay over the adapter is rejected by Channel (counts bad), does
        // not refresh last_ack_ms or HB.
        transport.socket_mut().push(&ack);
        link.tick(&mut transport, 60);
        assert_eq!(transport.stats().valid_len, 2);
        assert_eq!(link.stats().bad, 1);
        assert_eq!(link.stats().acks, 1);
        assert_eq!(link.status(60).last_ack_ms, Some(50));

        // Socket send failure is surfaced as `false` and counted on both sides.
        let mut failing = UdpTransport::new(FakeSocket::new());
        failing.socket_mut().fail_send = true;
        let mut link2 = NodeLink::new(node_channel(), LinkParams::default(), 2).unwrap();
        link2.tick(&mut failing, 0);
        assert_eq!(failing.stats().sent, 0);
        assert_eq!(failing.stats().send_errors, 1);
        assert_eq!(link2.stats().heartbeats_sent, 0);
        assert_eq!(link2.stats().send_errors, 1);
        assert_eq!(link2.heartbeat_lost(10_000), None);

        // NullSocket mirrors NullTransport: sends fail, recv is always None.
        let mut null = UdpTransport::new(NullSocket);
        let mut buf = [0u8; RECV_BUF_SIZE];
        assert_eq!(
            <UdpTransport<NullSocket> as LinkTransport>::recv(&mut null, &mut buf),
            None
        );
    }

    #[test]
    fn wrong_length_and_oversized_datagrams_are_marked_and_dropped() {
        let mut link = NodeLink::new(
            node_channel(),
            LinkParams {
                heartbeat_ms: 1_000,
                chaff_pct: 0,
            },
            7,
        )
        .unwrap();
        let mut transport = UdpTransport::new(FakeSocket::new());
        let mut server = server_channel();
        let mut payload = [0u8; MAX_PAYLOAD];

        link.tick(&mut transport, 0);
        let sent = transport.socket().outbox[0];
        let (typ, n) = server.open(&sent, &mut payload).unwrap();
        assert_eq!(typ, PacketType::Heartbeat);
        assert_eq!(n, 16);

        let mut ack = [0u8; DATAGRAM_SIZE];
        server
            .seal(PacketType::HeartbeatAck, &payload[..16], &mut ack)
            .unwrap();

        // Short (511), oversized (600 -> buffer truncates to 513), empty (0).
        let short = ack[..DATAGRAM_SIZE - 1].to_vec();
        let mut oversized = Vec::from(&ack[..]);
        oversized.extend_from_slice(&[0xAA; 88]);
        assert!(oversized.len() > RECV_BUF_SIZE);
        transport.socket_mut().push(&short);
        transport.socket_mut().push(&oversized);
        transport.socket_mut().push(&[]);

        link.tick(&mut transport, 50);
        let ts = transport.stats();
        assert_eq!(ts.received, 3);
        assert_eq!(ts.valid_len, 0);
        assert_eq!(ts.short, 2); // 511-byte short + 0-byte empty
        assert_eq!(ts.oversized, 1);
        assert_eq!(ts.wrong_len, 3);
        assert_eq!(link.stats().bad, 3);
        assert_eq!(link.stats().acks, 0);
        assert_eq!(link.stats().received, 3);
        // None of the wrong-length frames refreshed the heartbeat sensor.
        assert_eq!(link.heartbeat_lost(50), None);

        // A valid ack afterwards still authenticates normally.
        transport.socket_mut().push(&ack);
        link.tick(&mut transport, 100);
        assert_eq!(transport.stats().valid_len, 1);
        assert_eq!(link.stats().acks, 1);
        assert_eq!(link.stats().bad, 3);
        assert_eq!(link.heartbeat_lost(100), Some(0));

        // A later short frame cannot refresh HB after a valid ack either.
        transport.socket_mut().push(&short);
        link.tick(&mut transport, 30_100);
        assert_eq!(link.stats().acks, 1);
        assert_eq!(link.stats().bad, 4);
        assert_eq!(link.heartbeat_lost(30_100), Some(3000));
    }

    #[test]
    fn chaff_over_adapter_matches_sealed_shapes() {
        let mut link = NodeLink::new(
            node_channel(),
            LinkParams {
                heartbeat_ms: 100,
                chaff_pct: 20,
            },
            0xDEAD_BEEF,
        )
        .unwrap();
        let mut transport = UdpTransport::new(FakeSocket::new());
        let mut server = server_channel();
        let mut out = [0u8; MAX_PAYLOAD];

        for tick in 0..300u32 {
            link.tick(&mut transport, tick as u64 * 100);
        }
        let st = link.stats();
        assert_eq!(st.heartbeats_sent, 300);
        assert!(st.chaff_sent > 0, "chaff must be emitted: {st:?}");
        assert_eq!(transport.stats().sent, st.heartbeats_sent + st.chaff_sent);
        assert_eq!(transport.stats().send_errors, 0);
        // Every emitted datagram is exact 512 B and authenticates as HB/chaff.
        let mut seen_chaff = 0u64;
        for dg in &transport.socket().outbox {
            assert_eq!(dg.len(), DATAGRAM_SIZE);
            let (typ, _) = server.open(dg, &mut out).unwrap();
            match typ {
                PacketType::Heartbeat => {}
                PacketType::Chaff => seen_chaff += 1,
                other => panic!("unexpected packet type {other:?}"),
            }
        }
        assert_eq!(seen_chaff, st.chaff_sent);
    }

    /// Std loopback UDP socket implementing the same `DatagramSocket` trait.
    struct LoopbackSocket {
        sock: StdUdpSocket,
        peer: SocketAddr,
    }

    impl LoopbackSocket {
        fn new(bind: SocketAddr, peer: SocketAddr) -> Self {
            let sock = StdUdpSocket::bind(bind).unwrap();
            sock.set_nonblocking(true).unwrap();
            Self { sock, peer }
        }

        fn local_addr(&self) -> SocketAddr {
            self.sock.local_addr().unwrap()
        }
    }

    impl DatagramSocket for LoopbackSocket {
        fn send_datagram(&mut self, datagram: &[u8; DATAGRAM_SIZE]) -> bool {
            matches!(self.sock.send_to(datagram, self.peer), Ok(DATAGRAM_SIZE))
        }

        fn recv_datagram(&mut self, out: &mut [u8; RECV_BUF_SIZE]) -> Option<usize> {
            match self.sock.recv_from(out) {
                Ok((n, _)) => Some(n),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
                Err(_) => None,
            }
        }
    }

    #[test]
    fn loopback_udp_heartbeat_ack_hb_chaff_and_wrong_len() {
        // Real UDP loopback sockets on 127.0.0.1:0 (ephemeral ports).
        let server_sock = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        server_sock.set_nonblocking(true).unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let node_sock = LoopbackSocket::new("127.0.0.1:0".parse().unwrap(), server_addr);
        let node_addr = node_sock.local_addr();
        let mut transport = UdpTransport::new(node_sock);

        let mut link = NodeLink::new(
            node_channel(),
            LinkParams {
                heartbeat_ms: 1_000,
                chaff_pct: 0,
            },
            1,
        )
        .unwrap();
        let mut server = server_channel();
        let mut payload = [0u8; MAX_PAYLOAD];

        link.tick(&mut transport, 0);
        assert_eq!(link.stats().heartbeats_sent, 1);
        assert_eq!(transport.stats().sent, 1);

        // Server receives exactly 512 bytes on the wire.
        let mut srv_buf = [0u8; RECV_BUF_SIZE];
        let (n, _from) = wait_recv(&server_sock, &mut srv_buf).expect("server recv");
        assert_eq!(n, DATAGRAM_SIZE);
        let (typ, pn) = server.open(&srv_buf[..n], &mut payload).unwrap();
        assert_eq!(typ, PacketType::Heartbeat);
        assert_eq!(pn, 16);
        assert_eq!(u64::from_be_bytes(payload[..8].try_into().unwrap()), 0);

        // Server sends a 511-byte truncated ack, a 600-byte oversized frame,
        // then the valid 512-byte ack. All arrive at the node socket.
        let mut ack = [0u8; DATAGRAM_SIZE];
        server
            .seal(PacketType::HeartbeatAck, &payload[..16], &mut ack)
            .unwrap();
        server_sock.send_to(&ack[..511], node_addr).unwrap();
        let mut big = Vec::from(&ack[..]);
        big.extend_from_slice(&[0x55; 88]);
        server_sock.send_to(&big, node_addr).unwrap();
        server_sock.send_to(&ack, node_addr).unwrap();

        // Poll non-blocking adapter until all three datagrams are drained.
        let deadline = Instant::now() + Duration::from_secs(2);
        while transport.stats().received < 3 && Instant::now() < deadline {
            link.tick(&mut transport, 50);
            std::thread::sleep(Duration::from_millis(1));
        }
        let ts = transport.stats();
        assert_eq!(ts.received, 3);
        assert_eq!(ts.short, 1);
        assert_eq!(ts.oversized, 1);
        assert_eq!(ts.valid_len, 1);
        assert_eq!(link.stats().bad, 2);
        assert_eq!(link.stats().acks, 1);
        assert_eq!(link.heartbeat_lost(50), Some(0));
        assert_eq!(link.status(50).last_ack_ms, Some(50));
        assert_eq!(link.status(50).rtt_ms, Some(50));
        assert_eq!(link.heartbeat_lost(30_050), Some(3000));

        // No datagram ready: recv returns None (non-blocking).
        let mut buf = [0u8; RECV_BUF_SIZE];
        assert_eq!(transport.recv(&mut buf), None);

        // Chaff over real loopback: tick enough to emit sealed chaff.
        let mut c_link = NodeLink::new(
            node_channel(),
            LinkParams {
                heartbeat_ms: 100,
                chaff_pct: 50,
            },
            0x1234_5678,
        )
        .unwrap();
        let mut c_transport = UdpTransport::new(LoopbackSocket::new(
            "127.0.0.1:0".parse().unwrap(),
            server_sock.local_addr().unwrap(),
        ));
        for tick in 0..40u32 {
            c_link.tick(&mut c_transport, tick as u64 * 100);
        }
        assert!(c_link.stats().chaff_sent > 0);
        assert_eq!(
            c_transport.stats().sent,
            c_link.stats().heartbeats_sent + c_link.stats().chaff_sent
        );
        // Drain and authenticate every datagram received by the server.
        let mut count = 0u64;
        let mut server2 = server_channel();
        let deadline = Instant::now() + Duration::from_secs(2);
        while count < c_transport.stats().sent && Instant::now() < deadline {
            let mut b = [0u8; RECV_BUF_SIZE];
            match server_sock.recv_from(&mut b) {
                Ok((n, _)) => {
                    assert_eq!(n, DATAGRAM_SIZE);
                    let (typ, _) = server2.open(&b[..n], &mut payload).unwrap();
                    assert!(matches!(typ, PacketType::Heartbeat | PacketType::Chaff));
                    count += 1;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("server recv: {e}"),
            }
        }
        assert_eq!(count, c_transport.stats().sent);
    }

    fn wait_recv(
        sock: &StdUdpSocket,
        buf: &mut [u8; RECV_BUF_SIZE],
    ) -> Option<(usize, SocketAddr)> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match sock.recv_from(buf) {
                Ok((n, from)) => return Some((n, from)),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => return None,
            }
        }
    }
}
