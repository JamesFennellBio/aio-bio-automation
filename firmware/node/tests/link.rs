//! Host tests for the node core: cross-language golden vectors from Go,
//! sealed UDP, replay window, heartbeat/chaff state machine, QRUL table
//! apply, wire framing and hardware calibration/duty mapping.

#[allow(dead_code)]
mod data {
    include!("data/link_vectors.rs");
}

use data::*;
use qrul::{Act, Actuators, Sensor, Table};
use qslims_node::hardware::*;
use qslims_node::kdf::{derive_udp_keys, derive_udp_keys_server, kdf32};
use qslims_node::link::{LinkParams, LinkTransport, NodeLink, NullTransport};
use qslims_node::table::{parse_signed_table, TableError, TableStore, TableVerifier};
use qslims_node::udp::{Channel, PacketType, UdpError, DATAGRAM_SIZE, MAX_PAYLOAD};
use qslims_node::wire::{
    encode_packet, verify_packet, WireError, M_RULE_REQ, M_STATUS, SENDER_NODE, SENDER_SERVER,
    WIRE_EON, WIRE_EPOCH,
};
use std::collections::VecDeque;

fn node_channel() -> Channel {
    let (c2s, s2c) = derive_udp_keys(&SESSION_KEY);
    Channel::new(SESSION_ID, c2s, s2c)
}

fn server_channel() -> Channel {
    let (s2c, c2s) = derive_udp_keys_server(&SESSION_KEY);
    Channel::new(SESSION_ID, s2c, c2s)
}

#[test]
fn kdf_matches_go_golden_vectors() {
    let (c2s, s2c) = derive_udp_keys(&SESSION_KEY);
    assert_eq!(c2s, SEND_KEY);
    assert_eq!(s2c, RECV_KEY);
    assert_eq!(
        kdf32("qslims v1 link vector ctx", &[b"ab", b"c"]),
        MULTI_MATERIAL_KDF
    );
    // Server helper just swaps send/recv.
    let (ssend, srecv) = derive_udp_keys_server(&SESSION_KEY);
    assert_eq!(ssend, RECV_KEY);
    assert_eq!(srecv, SEND_KEY);
}

#[test]
fn sealed_datagrams_match_go_bytes_exactly() {
    let mut ch = node_channel();
    let mut dg = [0u8; DATAGRAM_SIZE];
    ch.seal(PacketType::Heartbeat, &HEARTBEAT_PAYLOAD, &mut dg)
        .unwrap();
    assert_eq!(&dg[..], &SEALED_HEARTBEAT[..]);
    assert_eq!(Channel::peek(&dg), Some(SESSION_ID));

    let mut chaff = [0u8; DATAGRAM_SIZE];
    ch.chaff(&mut chaff).unwrap();
    assert_eq!(&chaff[..], &SEALED_CHAFF[..]);
}

#[test]
fn open_matches_go_ack_and_chaff_vectors() {
    let mut recv = node_channel();
    let mut out = [0u8; MAX_PAYLOAD];
    let (typ, n) = recv.open(&SEALED_ACK, &mut out).unwrap();
    assert_eq!(typ, PacketType::HeartbeatAck);
    assert_eq!(n, HEARTBEAT_PAYLOAD.len());
    assert_eq!(&out[..n], &HEARTBEAT_PAYLOAD[..]);

    // Replay of the same authenticated datagram is refused.
    assert_eq!(recv.open(&SEALED_ACK, &mut out), Err(UdpError::Replay));

    // Chaff opens and is reported as Chaff (then dropped by the link layer).
    let mut recv2 = node_channel();
    let mut out2 = [0u8; MAX_PAYLOAD];
    // SEALED_CHAFF is counter 2 on the node send key, so the server-side
    // channel (recv = c2s) authenticates it.
    let mut server = server_channel();
    let (typ, n) = server.open(&SEALED_CHAFF, &mut out2).unwrap();
    assert_eq!(typ, PacketType::Chaff);
    assert_eq!(n, 0);
    let _ = recv2.open(&SEALED_ACK, &mut out2);
}

#[test]
fn udp_error_paths_and_auth_fail_closed() {
    let mut send = node_channel();
    let mut recv = server_channel();
    let mut out = [0u8; MAX_PAYLOAD];
    let mut dg = [0u8; DATAGRAM_SIZE];

    // Payload limit.
    let too_big = [0u8; MAX_PAYLOAD + 1];
    assert_eq!(
        send.seal(PacketType::Telemetry, &too_big, &mut dg),
        Err(UdpError::PayloadTooLarge)
    );
    // Max payload fits.
    let max = [7u8; MAX_PAYLOAD];
    send.seal(PacketType::Telemetry, &max, &mut dg).unwrap();
    let (typ, n) = recv.open(&dg, &mut out).unwrap();
    assert_eq!(typ, PacketType::Telemetry);
    assert_eq!(n, MAX_PAYLOAD);
    assert!(out[..n].iter().all(|&b| b == 7));

    // Wrong length / wrong session.
    assert_eq!(recv.open(&dg[..511], &mut out), Err(UdpError::WrongSize));
    let mut wrong_id = dg;
    wrong_id[0] ^= 1;
    assert_eq!(
        recv.open(&wrong_id, &mut out),
        Err(UdpError::UnknownSession)
    );

    // Forged high counter must not advance the replay window (auth before accept).
    let mut send2 = node_channel();
    let mut recv2 = server_channel();
    let mut real = [0u8; DATAGRAM_SIZE];
    send2
        .seal(PacketType::Heartbeat, &HEARTBEAT_PAYLOAD, &mut real)
        .unwrap();
    let mut forged = real;
    forged[8..16].copy_from_slice(&100u64.to_be_bytes());
    assert_eq!(recv2.open(&forged, &mut out), Err(UdpError::Auth));
    // Real counter 1 is still fresh and opens.
    let (typ, n) = recv2.open(&real, &mut out).unwrap();
    assert_eq!(typ, PacketType::Heartbeat);
    assert_eq!(n, 16);

    // Tampered ciphertext/tag fails auth (on a fresh counter).
    let mut send3 = node_channel();
    let mut recv3 = server_channel();
    let mut fresh = [0u8; DATAGRAM_SIZE];
    send3.seal(PacketType::Heartbeat, b"x", &mut fresh).unwrap();
    fresh[500] ^= 1;
    assert_eq!(recv3.open(&fresh, &mut out), Err(UdpError::Auth));
}

#[test]
fn replay_window_sliding_and_too_old() {
    let mut send = node_channel();
    let mut recv = server_channel();
    let mut out = [0u8; MAX_PAYLOAD];

    let mut d1 = [0u8; DATAGRAM_SIZE];
    send.seal(PacketType::Heartbeat, b"a", &mut d1).unwrap();
    let mut d2 = [0u8; DATAGRAM_SIZE];
    send.seal(PacketType::Heartbeat, b"b", &mut d2).unwrap();
    let mut d3 = [0u8; DATAGRAM_SIZE];
    send.seal(PacketType::Heartbeat, b"c", &mut d3).unwrap();

    // Out of order within window: 3, 2, 1 all accepted once.
    assert!(recv.open(&d3, &mut out).is_ok());
    assert!(recv.open(&d2, &mut out).is_ok());
    assert!(recv.open(&d1, &mut out).is_ok());
    assert_eq!(recv.open(&d1, &mut out), Err(UdpError::Replay));
    assert_eq!(recv.open(&d3, &mut out), Err(UdpError::Replay));

    // Advance >1024 counters: old counters fall out of the window.
    let mut send2 = node_channel();
    let mut recv2 = server_channel();
    let mut first = [0u8; DATAGRAM_SIZE];
    send2
        .seal(PacketType::Heartbeat, b"first", &mut first)
        .unwrap();
    let mut last = [0u8; DATAGRAM_SIZE];
    for i in 2..=1026u64 {
        send2
            .seal(PacketType::Heartbeat, &i.to_be_bytes(), &mut last)
            .unwrap();
    }
    assert!(recv2.open(&first, &mut out).is_ok());
    assert!(recv2.open(&last, &mut out).is_ok());
    // counter 1 is now exactly 1025 behind top=1026 -> outside window.
    assert_eq!(recv2.open(&first, &mut out), Err(UdpError::Replay));
}

struct MockTransport {
    inbox: VecDeque<Vec<u8>>,
    outbox: Vec<[u8; DATAGRAM_SIZE]>,
    fail_send: bool,
}

impl MockTransport {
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

impl LinkTransport for MockTransport {
    fn send(&mut self, datagram: &[u8; DATAGRAM_SIZE]) -> bool {
        if self.fail_send {
            return false;
        }
        self.outbox.push(*datagram);
        true
    }
    fn recv(&mut self, out: &mut [u8; DATAGRAM_SIZE + 1]) -> Option<usize> {
        let dg = self.inbox.pop_front()?;
        let n = dg.len().min(out.len());
        out[..n].copy_from_slice(&dg[..n]);
        Some(n)
    }
}

#[test]
fn link_heartbeat_ack_and_hb_sensor() {
    let params = LinkParams {
        heartbeat_ms: 1_000,
        chaff_pct: 0,
    };
    let mut link = NodeLink::new(node_channel(), params, 1).unwrap();
    let mut transport = MockTransport::new();
    let mut server = server_channel();
    let mut payload = [0u8; MAX_PAYLOAD];
    let mut peer_payload = [0u8; MAX_PAYLOAD];

    // Offline: HB is missing (None), never 0.
    assert_eq!(link.heartbeat_lost(0), None);
    assert_eq!(link.status(0).last_ack_ms, None);

    // First tick sends heartbeat immediately.
    link.tick(&mut transport, 0);
    assert_eq!(transport.outbox.len(), 1);
    assert_eq!(link.stats().heartbeats_sent, 1);
    let (typ, n) = server.open(&transport.outbox[0], &mut payload).unwrap();
    assert_eq!(typ, PacketType::Heartbeat);
    assert_eq!(n, 16);
    assert_eq!(u64::from_be_bytes(payload[..8].try_into().unwrap()), 0);
    assert_eq!(u64::from_be_bytes(payload[8..16].try_into().unwrap()), 1);
    // Still offline until an authenticated ack arrives.
    assert_eq!(link.heartbeat_lost(10), None);

    // Server echoes the 16-byte payload as heartbeat ack.
    let mut ack = [0u8; DATAGRAM_SIZE];
    server
        .seal(PacketType::HeartbeatAck, &payload[..16], &mut ack)
        .unwrap();
    transport.push(&ack);
    link.tick(&mut transport, 50);
    assert_eq!(link.stats().acks, 1);
    assert_eq!(link.heartbeat_lost(50), Some(0));
    let st = link.status(50);
    assert_eq!(st.last_ack_ms, Some(50));
    assert_eq!(st.rtt_ms, Some(50));
    // 30 s later: 3000 fixed-point (= R9 threshold 30s).
    assert_eq!(link.heartbeat_lost(30_050), Some(3000));

    // Replay of the same ack is rejected and does not refresh the ack time.
    transport.push(&ack);
    link.tick(&mut transport, 60);
    assert_eq!(link.stats().bad, 1);
    assert_eq!(link.stats().acks, 1);
    assert_eq!(link.status(60).last_ack_ms, Some(50));

    // Chaff inbound counts, telemetry/heartbeat ignore path is safe.
    let mut chaff = [0u8; DATAGRAM_SIZE];
    server.chaff(&mut chaff).unwrap();
    transport.push(&chaff);
    let mut bogus = [0u8; DATAGRAM_SIZE];
    server
        .seal(PacketType::Telemetry, b"xyz", &mut bogus)
        .unwrap();
    transport.push(&bogus);
    link.tick(&mut transport, 70);
    assert_eq!(link.stats().chaff_in, 1);
    // Open a heartbeat sent by the peer channel just to keep peer_payload used.
    let mut hb2 = [0u8; DATAGRAM_SIZE];
    server
        .seal(PacketType::Heartbeat, &HEARTBEAT_PAYLOAD, &mut hb2)
        .unwrap();
    let mut node2 = node_channel();
    node2.open(&hb2, &mut peer_payload).unwrap();
}

#[test]
fn link_chaff_share_and_pacing() {
    let params = LinkParams {
        heartbeat_ms: 100,
        chaff_pct: 20,
    };
    let mut link = NodeLink::new(node_channel(), params, 0xDEAD_BEEF).unwrap();
    let mut transport = MockTransport::new();
    let mut server = server_channel();
    let mut out = [0u8; MAX_PAYLOAD];

    // Run 100 s at a 100 ms control tick: 1000 heartbeats; ~250 chaff total.
    for tick in 0..1000u32 {
        link.tick(&mut transport, tick as u64 * 100);
    }
    let stats = link.stats();
    assert_eq!(stats.heartbeats_sent, 1000);
    let total = stats.heartbeats_sent + stats.chaff_sent;
    let share = stats.chaff_sent as f64 / total as f64;
    assert!(
        (0.15..=0.25).contains(&share),
        "chaff share {share} (chaff={}, hb={})",
        stats.chaff_sent,
        stats.heartbeats_sent
    );
    // Every emitted datagram authenticates as its expected type.
    for dg in &transport.outbox {
        let (typ, _) = server.open(dg, &mut out).unwrap();
        assert!(matches!(typ, PacketType::Heartbeat | PacketType::Chaff));
    }

    // pct=0 -> no chaff at all.
    let mut clean = NodeLink::new(
        node_channel(),
        LinkParams {
            heartbeat_ms: 100,
            chaff_pct: 0,
        },
        7,
    )
    .unwrap();
    let mut t2 = MockTransport::new();
    for tick in 0..50u32 {
        clean.tick(&mut t2, tick as u64 * 100);
    }
    assert_eq!(clean.stats().chaff_sent, 0);
    assert_eq!(clean.stats().heartbeats_sent, 50);

    // Bad params rejected.
    assert!(NodeLink::new(
        node_channel(),
        LinkParams {
            heartbeat_ms: 5,
            chaff_pct: 10
        },
        1
    )
    .is_err());
    assert!(NodeLink::new(
        node_channel(),
        LinkParams {
            heartbeat_ms: 100,
            chaff_pct: 91
        },
        1
    )
    .is_err());
}

#[test]
fn link_null_transport_and_send_failure() {
    let mut null_probe = NullTransport;
    assert_eq!(null_probe.recv(&mut [0u8; 513]), None);
    let mut link = NodeLink::new(node_channel(), LinkParams::default(), 42).unwrap();
    let mut null = NullTransport;
    link.tick(&mut null, 0);
    assert_eq!(link.stats().heartbeats_sent, 0);
    assert_eq!(link.stats().send_errors, 1);
    // No ack ever arrives through NullTransport: HB remains missing/false.
    for t in 1..100u64 {
        link.tick(&mut null, t * 100);
    }
    assert_eq!(link.heartbeat_lost(10_000), None);
    let st = link.stats();
    assert_eq!(st.heartbeats_sent, 0);
    assert_eq!(st.chaff_sent, 0);
    assert_eq!(st.acks, 0);
    assert_eq!(st.chaff_in, 0);
    assert_eq!(st.bad, 0);
    assert_eq!(st.received, 0);
    assert!(st.send_errors >= 10, "send failures counted: {st:?}");

    // Transport send failure is counted, no panic.
    let mut link2 = NodeLink::new(node_channel(), LinkParams::default(), 42).unwrap();
    let mut t = MockTransport::new();
    t.fail_send = true;
    link2.tick(&mut t, 0);
    assert_eq!(link2.stats().send_errors, 1);
    assert_eq!(link2.stats().heartbeats_sent, 0);

    // Oversized inbound datagram counted bad, no panic.
    let mut t3 = MockTransport::new();
    t3.push(&[0u8; DATAGRAM_SIZE + 1]);
    let mut link3 = NodeLink::new(node_channel(), LinkParams::default(), 42).unwrap();
    link3.tick(&mut t3, 0);
    assert_eq!(link3.stats().bad, 1);
}

struct MockVerifier {
    accept: bool,
    expect_table: Vec<u8>,
    expect_sig: Vec<u8>,
}

impl TableVerifier for MockVerifier {
    fn verify_rule_table(&self, table: &[u8], signature: &[u8]) -> bool {
        self.accept && table == self.expect_table && signature == self.expect_sig
    }
}

fn raw_table(version: u8, rules: &[qrul::Instr]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"QRUL");
    b.push(version);
    b.extend_from_slice(&(rules.len() as u16).to_be_bytes());
    for r in rules {
        b.extend_from_slice(&[r.op, r.sensor, r.cmp, r.act, r.aop]);
        b.extend_from_slice(&r.thr.to_be_bytes());
        b.extend_from_slice(&r.val.to_be_bytes());
    }
    b
}

#[test]
fn table_store_builtin_pulled_and_signed_apply() {
    let mut store = TableStore::new();
    assert!(!store.is_loaded());
    assert!(store.table().is_none());

    store.load_builtin(&DEFAULT_TABLE).unwrap();
    assert!(store.is_loaded());
    assert_eq!(store.table().unwrap().version(), 1);
    assert_eq!(store.table().unwrap().len(), 5);

    // Pulled table (raw QRUL from authenticated MStatus body): apply new version.
    let pulled = raw_table(2, &[qrul::Instr::new(1, 1, 3, 1, 2, 4500, 10)]);
    store.apply_pulled(&pulled).unwrap();
    assert_eq!(store.table().unwrap().version(), 2);
    assert_eq!(store.table().unwrap().len(), 1);

    let previous = store.table().unwrap().clone();

    // Bad magic / length / too many rules: rejected, previous table stays.
    let mut bad_magic = pulled.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        store.apply_pulled(&bad_magic),
        Err(TableError::Decode(_))
    ));
    assert_eq!(store.table().unwrap(), &previous);

    let mut too_many = Vec::new();
    too_many.extend_from_slice(b"QRUL");
    too_many.push(1);
    too_many.extend_from_slice(&129u16.to_be_bytes());
    assert!(matches!(
        store.apply_pulled(&too_many),
        Err(TableError::Decode(_))
    ));
    assert_eq!(store.table().unwrap(), &previous);

    let invalid = raw_table(3, &[qrul::Instr::new(1, 9, 1, 1, 1, 100, 1)]);
    assert!(matches!(
        store.apply_pulled(&invalid),
        Err(TableError::Invalid(_))
    ));
    assert_eq!(store.table().unwrap(), &previous);

    assert_eq!(store.apply_pulled(&[]), Err(TableError::Empty));
    let huge = vec![0u8; qslims_node::table::MAX_TABLE_BYTES + 1];
    assert!(matches!(
        store.apply_pulled(&huge),
        Err(TableError::TooLarge { .. })
    ));
    assert_eq!(store.table().unwrap(), &previous);

    // Signed push envelope vector from Go Enc.Bytes layout.
    let (table, sig) = parse_signed_table(&SIGNED_BODY).unwrap();
    assert_eq!(table, &DEFAULT_TABLE[..]);
    assert_eq!(sig, &SIGNED_SIG[..]);

    // Wrong verifier expectation rejects and keeps table.
    let reject = MockVerifier {
        accept: false,
        expect_table: table.to_vec(),
        expect_sig: sig.to_vec(),
    };
    assert_eq!(
        store.apply_signed(&SIGNED_BODY, &reject),
        Err(TableError::SignatureRejected)
    );
    assert_eq!(store.table().unwrap(), &previous);

    // Matching verifier accepts and applies the signed default table.
    let accept = MockVerifier {
        accept: true,
        expect_table: table.to_vec(),
        expect_sig: sig.to_vec(),
    };
    store.apply_signed(&SIGNED_BODY, &accept).unwrap();
    assert_eq!(store.table().unwrap().version(), 1);
    assert_eq!(store.table().unwrap().len(), 5);

    // Malformed envelopes.
    assert_eq!(parse_signed_table(&[0, 1]), Err(TableError::Frame));
    assert_eq!(parse_signed_table(&[0, 5, 1, 2]), Err(TableError::Frame));
    let mut trailing = SIGNED_BODY.to_vec();
    trailing.push(0);
    assert_eq!(
        store.apply_signed(&trailing, &accept),
        Err(TableError::Frame)
    );

    // Decoded table actually runs with Go-parity qrul semantics.
    let t: &Table = store.table().unwrap();
    assert!(t.validate().is_ok());
    let mut r = qrul::Readings::new();
    let mut acts = Actuators::new();
    acts.set(Act::Heater, 5_000);
    r.set(Sensor::T, 3800);
    let out = t.step(&r, &mut acts);
    assert_eq!(out.fires.as_slice().len(), 1);
    assert_eq!(acts.get(Act::Heater), 4_000);
}

#[test]
fn wire_packets_match_go_framing() {
    let mut buf = [0u8; 256];
    let n = encode_packet(SENDER_NODE, M_RULE_REQ, &[], WIRE_EPOCH, WIRE_EON, &mut buf).unwrap();
    assert_eq!(n, WIRE_RULE_REQ.len());
    assert_eq!(&buf[..n], &WIRE_RULE_REQ[..]);

    let mut buf2 = [0u8; 256];
    let n2 = encode_packet(
        SENDER_SERVER,
        M_STATUS,
        &DEFAULT_TABLE,
        WIRE_EPOCH,
        WIRE_EON,
        &mut buf2,
    )
    .unwrap();
    assert_eq!(n2, WIRE_STATUS_TABLE.len());
    assert_eq!(&buf2[..n2], &WIRE_STATUS_TABLE[..]);

    let p = verify_packet(&buf2[..n2]).unwrap();
    assert_eq!(p.sender, SENDER_SERVER);
    assert_eq!(p.msg_type, M_STATUS);
    assert_eq!(p.body, &DEFAULT_TABLE[..]);
    assert_eq!(p.epoch, WIRE_EPOCH);
    assert_eq!(p.eon, WIRE_EON);

    let mut bad = buf2;
    bad[n2 - 45] ^= 1; // body byte
    assert_eq!(verify_packet(&bad[..n2]), Err(WireError::Checksum));
    bad = buf2;
    let ck_pos = 6 + DEFAULT_TABLE.len();
    bad[ck_pos] ^= 1;
    assert_eq!(verify_packet(&bad[..n2]), Err(WireError::Checksum));
    assert_eq!(verify_packet(&buf2[..n2 - 1]), Err(WireError::Frame));
    assert_eq!(verify_packet(&buf2[..10]), Err(WireError::Frame));

    let mut tiny = [0u8; 8];
    assert!(matches!(
        encode_packet(
            SENDER_NODE,
            M_RULE_REQ,
            &[],
            WIRE_EPOCH,
            WIRE_EON,
            &mut tiny
        ),
        Err(WireError::OutputTooSmall { .. })
    ));
}

#[test]
fn hardware_duty_and_pwm_mapping() {
    assert_eq!(percent_from_duty(-1), 0);
    assert_eq!(percent_from_duty(0), 0);
    assert_eq!(percent_from_duty(49), 0);
    assert_eq!(percent_from_duty(50), 1);
    assert_eq!(percent_from_duty(100), 1);
    assert_eq!(percent_from_duty(5_000), 50);
    assert_eq!(percent_from_duty(9_950), 100);
    assert_eq!(percent_from_duty(10_000), 100);
    assert_eq!(percent_from_duty(99_999), 100);

    assert_eq!(percent_from_rpm(-5), 0);
    assert_eq!(percent_from_rpm(0), 0);
    assert_eq!(percent_from_rpm(600), 1);
    assert_eq!(percent_from_rpm(60_000), 50);
    assert_eq!(percent_from_rpm(120_000), 100);
    assert_eq!(percent_from_rpm(999_999), 100);

    let mut acts = Actuators::new();
    acts.set(Act::Heater, 5_000);
    acts.set(Act::Base, 10_000);
    acts.set(Act::Valve, 2_500);
    acts.set(Act::Agitator, 60_000);
    assert_eq!(actuator_duties(&acts, false), [50, 100, 25, 50]);
    // SAFE_STATE forces every output to 0% regardless of table values.
    assert_eq!(actuator_duties(&acts, true), [0, 0, 0, 0]);
}

#[test]
fn hardware_adc_calibration_and_tach() {
    assert_eq!(adc_mv_to_fixed(Sensor::T, 0), Some(0));
    assert_eq!(adc_mv_to_fixed(Sensor::T, 370), Some(3700));
    assert_eq!(adc_mv_to_fixed(Sensor::T, 3_300), Some(33_000));
    assert_eq!(adc_mv_to_fixed(Sensor::T, 4_000), Some(33_000));
    assert_eq!(adc_mv_to_fixed(Sensor::Ph, 1_650), Some(700));
    assert_eq!(adc_mv_to_fixed(Sensor::Ph, 3_300), Some(1_400));
    assert_eq!(adc_mv_to_fixed(Sensor::Do, 1_650), Some(5_000));
    assert_eq!(adc_mv_to_fixed(Sensor::Do, 3_300), Some(10_000));
    assert_eq!(adc_mv_to_fixed(Sensor::Od, 1_650), Some(200));
    assert_eq!(adc_mv_to_fixed(Sensor::Od, 3_300), Some(400));
    assert_eq!(adc_mv_to_fixed(Sensor::P, 1_650), Some(500));
    assert_eq!(adc_mv_to_fixed(Sensor::P, 3_300), Some(1_000));
    assert_eq!(adc_mv_to_fixed(Sensor::Rpm, 1_000), None);
    assert_eq!(adc_mv_to_fixed(Sensor::Hb, 1_000), None);

    assert_eq!(rpm_from_pulses(0, 1_000, 10), 0);
    assert_eq!(rpm_from_pulses(-3, 1_000, 10), 0);
    assert_eq!(rpm_from_pulses(25, 1_000, 10), 15_000); // 150.00 rpm
    assert_eq!(rpm_from_window(25), 15_000);
    assert_eq!(rpm_from_window(200), 120_000); // 1200.00 rpm clamp
    assert_eq!(rpm_from_window(1_000), 120_000);

    // Pin map stays consistent across both chips.
    assert_eq!([PIN_T, PIN_PH, PIN_DO, PIN_OD, PIN_P], [0, 1, 2, 3, 4]);
    assert_eq!(
        [PIN_HEATER, PIN_BASE, PIN_VALVE, PIN_AGITATOR],
        [5, 6, 7, 10]
    );
    assert_ne!(PIN_RPM_TACH, PIN_LED);
}
