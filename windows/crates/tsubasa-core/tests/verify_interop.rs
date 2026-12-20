use parking_lot::Mutex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tsubasa_core::crypto::handshake_key;
use tsubasa_core::stream::bbr::{BbrMode, RateSample, StreamBBR};
use tsubasa_core::stream::stripe::{covered, LossShare, STRIPE_MAX};
use tsubasa_core::stream::tally::{Arrivals, HeldStripe, Tally};
use tsubasa_core::stream::wire::{StreamByteQueue, StreamFrameType, StreamWireCodec};
use tsubasa_core::{
    decode_hex, derive_psk_hex, encode_hex, fec_rebuild, gf_kernel_name, BlockRepair, FECBlock,
    FECDecoder, FECEncoder, FrameCodec, FrameType, NodeConfig, ObfsMode, Obfuscator, ReorderBuffer,
    RepairMeta, ReplayVerdict, ReplayWindow, SplitRules, StreamConfig, StreamConn, StreamError,
    TsubasaEngine, TsubasaInitiator, TsubasaResponder, TunnelConfig, CAP_DATAGRAM, CAP_OLD_STREAM,
    CAP_STREAM,
};

#[test]
fn golden_vectors_vs_go_and_split_rules() {
    assert_eq!(TsubasaEngine::ENGINE_VERSION, "3.0.1-rust");
    let kernel = gf_kernel_name();
    println!("[INFO] Active GF(256) SIMD kernel: {kernel}");
    #[cfg(target_arch = "aarch64")]
    assert_eq!(kernel, "neon");
    #[cfg(target_arch = "x86_64")]
    assert!(matches!(kernel, "avx2" | "ssse3" | "scalar"));

    // 1. Argon2id DerivePSK (64 MiB, t=3, p=4)
    let psk_cases = [
        ("", "907a115508b7acec14018bb840ec9cde066b1182a99971c0a05e1c9f3f6e713b"),
        (
            "yamabiko-test-secret",
            "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039",
        ),
        (
            "你好世界-tsubasa-2026!",
            "48b8bd514d5226deca9d903a311c180d00cb409f430ea3e8ebb91b1f261cf878",
        ),
    ];
    for (pw, expected) in psk_cases {
        let got = derive_psk_hex(pw);
        assert_eq!(got, expected, "Argon2id DerivePSK mismatch for {:?}", pw);
    }

    // 2. HKDF-Expand handshakeKey & rc.3 128..=280 handshake padding + capabilities
    let psk = decode_hex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039").unwrap();
    let bind = b"0123456789abcdef0123456789abcdef";
    let hk = handshake_key(&psk, bind);
    assert_eq!(
        encode_hex(&hk),
        "e1d8acb3ce5085ef80b00f00d08af6cfbe2626a1148e3d4cd239cd2445bf6139"
    );
    assert_eq!(CAP_STREAM, 1 << 3);
    assert_eq!(CAP_DATAGRAM, 1 << 4);
    assert_eq!(CAP_OLD_STREAM, (1 << 1) | (1 << 2));

    let init = TsubasaInitiator::new(&psk, CAP_STREAM | CAP_DATAGRAM).unwrap();
    let init_wire = init.make_hello().unwrap();
    assert!(
        (128..=280).contains(&init_wire.len()),
        "unexpected rc.3 Init length {}",
        init_wire.len()
    );
    let resp = TsubasaResponder::new(&psk, CAP_OLD_STREAM).unwrap();
    let (resp_wire, srv_sess) = resp.accept(&init_wire).unwrap();
    let cli_sess = init.finish(&resp_wire).unwrap();
    assert!(!cli_sess.has_capability(CAP_STREAM));
    assert!(cli_sess.peer_announced(CAP_OLD_STREAM));
    assert!(srv_sess.peer_announced(CAP_STREAM));
    let w0 = srv_sess.seal(0, b"pkt0");
    let _w1 = srv_sess.seal(0, b"pkt1");
    let w2 = srv_sess.seal(0, b"pkt2");
    let _ = cli_sess.open_packet(&w0).unwrap();
    let _ = cli_sess.open_packet(&w2).unwrap();
    assert_eq!(cli_sess.arrived(), (2, 3));

    // 3. Obfuscator QUIC/DTLS/TLS/Plain
    let expected_inner = decode_hex("12345678aabbccdd0102030405060708090a").unwrap();
    let go_wrapped =
        decode_hex("645a6326041809ec03458a0f4953e321f05e8ed74963570849597f81cb36606a7b2e47")
            .unwrap();
    let obf = Obfuscator::new(&psk, ObfsMode::Quic);
    assert_eq!(obf.unwrap(&go_wrapped).unwrap(), expected_inner);

    let rs_wrapped = obf.wrap(&expected_inner);
    assert_eq!(rs_wrapped[0] & 0xC0, 0x40);
    assert_eq!(&rs_wrapped[1..5], &go_wrapped[1..5]);
    for m in ObfsMode::ALL {
        obf.set_mode(m);
        let w = obf.wrap(&expected_inner);
        assert_eq!(w.len(), expected_inner.len() + 17);
        assert_eq!(obf.unwrap(&w).unwrap(), expected_inner);
    }

    // 4. GF(256) SplitMix64 FEC Encoder + rc.3 FECBlock / missing-only fec_rebuild
    let mut enc = FECEncoder::new();
    let s0 = b"packet-zero-hello".to_vec();
    let s1 = b"packet-one-world-longer-payload!".to_vec();
    let s2 = b"pkt2".to_vec();
    enc.add_source(s0.clone());
    enc.add_source(s1.clone());
    enc.add_source(s2.clone());
    let (metas, coded) = enc.seal(2);
    assert_eq!(
        metas[0],
        RepairMeta {
            gen: 0,
            k: 3,
            e: 34,
            seed: 0,
            mixed: false,
        }
    );
    assert_eq!(
        encode_hex(&coded[0]),
        "004971f5d5b10000003cf1be0f59dabe00320f6eadec9f1da3a22104526ead045c89"
    );
    assert_eq!(
        metas[1],
        RepairMeta {
            gen: 0,
            k: 3,
            e: 34,
            seed: 885_181_228,
            mixed: false,
        }
    );
    assert_eq!(
        encode_hex(&coded[1]),
        "00ca85e85e095d3604573da1af654abefbfeafb5d0f3d59370be361f10b5d01fb037"
    );

    // FECBlock produces identical mixed SplitMix64 symbols to FECEncoder(mixed=true, gen=0)
    let block = FECBlock::new(&[s0.clone(), s1.clone(), s2.clone()]);
    let (b_seed0, b_sym0) = block.repair(0);
    let (b_seed1, b_sym1) = block.repair(1);
    assert_eq!(
        encode_hex(&b_sym0),
        "00614e40f2988e821c76e2c6d7dc179bdbfdd780ca07ec6b7e60f9781280ca78a655"
    );
    assert_eq!(
        encode_hex(&b_sym1),
        "0009c329485f6f8e80c57a35b05bfbf216c7b09256e187f469e31a127c92561243d4"
    );
    let rebuilt_map = fec_rebuild(
        &[None, Some(s1.as_slice()), None],
        &[
            BlockRepair {
                seed: b_seed0,
                coded: b_sym0,
            },
            BlockRepair {
                seed: b_seed1,
                coded: b_sym1,
            },
        ],
        block.e(),
    )
    .expect("missing-only fec_rebuild");
    assert_eq!(rebuilt_map.len(), 2);
    assert_eq!(rebuilt_map[&0], s0);
    assert_eq!(rebuilt_map[&2], s2);

    // FrameCodec rc.3 FecCfgRest/Keep/Wide + Ports + Stream
    let fc_rest = FrameCodec::build_fec_cfg(
        1,
        0,
        FrameCodec::FEC_CFG_HARQ | FrameCodec::FEC_CFG_REST | FrameCodec::FEC_CFG_WIDE,
        0,
    );
    let parsed_fc = FrameCodec::parse(&fc_rest).unwrap();
    assert_eq!(parsed_fc.frame_type, FrameType::FecCfg);
    assert_ne!(parsed_fc.fec_flags & FrameCodec::FEC_CFG_REST, 0);
    assert_ne!(parsed_fc.fec_flags & FrameCodec::FEC_CFG_WIDE, 0);

    let ports_raw = [0x10u8, 2, 0x3B, 0xC4, 0x3B, 0xC5];
    let parsed_ports = FrameCodec::parse(&ports_raw).unwrap();
    assert_eq!(parsed_ports.frame_type, FrameType::Ports);
    assert_eq!(parsed_ports.ports, vec![15300, 15301]);

    // 5. ReplayWindow & ReorderBuffer
    let mut rw = ReplayWindow::new();
    assert_eq!(rw.admit(0), ReplayVerdict::Accepted);
    assert_eq!(rw.admit(0), ReplayVerdict::Duplicate);
    assert_eq!(rw.admit(9000), ReplayVerdict::Accepted);
    assert_eq!(rw.admit(872), ReplayVerdict::TooOld);
    assert_eq!(rw.admit(873), ReplayVerdict::Accepted);

    let mut rb = ReorderBuffer::new(0, 16, Duration::from_millis(40));
    rb.accept_late(Duration::from_secs(1));
    let t0 = Instant::now();
    assert_eq!(rb.push(0, vec![0], t0), vec![vec![0]]);
    assert!(rb.push(2, vec![2], t0).is_empty());
    assert_eq!(rb.push(1, vec![1], t0), vec![vec![1], vec![2]]);
    assert!(rb.push(4, vec![4], t0).is_empty());
    assert_eq!(rb.flush(t0 + Duration::from_millis(45)), vec![vec![4]]);
    assert_eq!(rb.push(3, vec![3], t0 + Duration::from_millis(100)), vec![vec![3]]);

    // 6. SplitRules & NodeConfig URI roundtrip
    let rules = SplitRules::shared();
    assert!(rules.cidr_count() > 3000);
    assert!(rules.is_direct_public_ipv4(u32::from(Ipv4Addr::new(223, 5, 5, 5))));
    assert!(!rules.is_direct_public_ipv4(u32::from(Ipv4Addr::new(1, 1, 1, 1))));
    assert!(rules.is_direct_domain("www.baidu.com"));
    assert!(!rules.is_direct_domain("github.com"));

    let uri = "tsubasa://secret-pw@example.net:15300?obfs=quic&hop=15000-15999&sni=cdn.example.net#Tokyo";
    let parsed = NodeConfig::parse_import(uri, "").unwrap();
    assert_eq!(parsed.server, "example.net:15300");
    assert_eq!(parsed.password, "secret-pw");
    assert_eq!(parsed.tcp_sni, "cdn.example.net");
    assert_eq!(parsed.name, "Tokyo");
    let reparsed = NodeConfig::parse_import(&parsed.share_uri(), "").unwrap();
    assert_eq!(reparsed.server, parsed.server);
}

#[test]
fn fec_high_throughput_and_memory_cap_stress() {
    let total_pkts = 25_000usize;
    let pkt_size = 1200usize;
    let max_dec_bytes = 4 * 1024 * 1024usize;

    let mut enc = FECEncoder::new();
    enc.set_retention(256, 2 * 1024 * 1024, Duration::from_millis(800));
    let mut dec = FECDecoder::new(256, max_dec_bytes);
    dec.set_retention(256, Duration::from_millis(400), Some(max_dec_bytes));

    let payload = vec![0x5Au8; pkt_size];
    let t0 = Instant::now();
    let mut delivered = 0usize;
    let mut reconstructed = 0usize;
    let mut peak = 0usize;

    for i in 0..total_pkts {
        let (gen, idx) = enc.add_source(payload.clone());
        if i % 10 != 3 {
            for s in dec.add_source(gen, idx, &payload) {
                delivered += 1;
                if s.reconstructed {
                    reconstructed += 1;
                }
            }
        }
        if enc.pending() >= 16 {
            let (metas, coded) = enc.seal(3);
            for (m, c) in metas.into_iter().zip(coded.into_iter()) {
                for s in dec.add_repair(m, &c) {
                    delivered += 1;
                    if s.reconstructed {
                        reconstructed += 1;
                    }
                }
            }
        }
        peak = peak.max(dec.current_held_bytes());
    }
    let (tail_m, tail_c) = enc.seal(3);
    for (m, c) in tail_m.into_iter().zip(tail_c.into_iter()) {
        for s in dec.add_repair(m, &c) {
            delivered += 1;
            if s.reconstructed {
                reconstructed += 1;
            }
        }
    }

    let elapsed = t0.elapsed().as_secs_f64();
    assert_eq!(delivered, total_pkts);
    assert_eq!(reconstructed, total_pkts / 10);
    assert!(peak <= max_dec_bytes + 65536);
    assert!(elapsed < 3.0, "FEC stress too slow: {elapsed:.2}s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_wire_bbr_stripe_tally_and_unit_tests() {
    // 1. rc.3 StreamWireCodec roundtrip for report prefix + numbered body
    let tally = Tally {
        largest: 16_385,
        delay: 1234,
        settled: 16_380,
        next: 16_300,
        missing: 5,
        bytes: 1_500_000,
        ahead: 4_800,
        stripes: vec![
            HeldStripe {
                first: 16_257,
                whole: false,
                packets: 61,
                repairs: 4,
            },
            HeldStripe {
                first: 16_321,
                whole: true,
                packets: 0,
                repairs: 0,
            },
        ],
        more: false,
    };
    let mut reports = Vec::new();
    StreamWireCodec::append_tally(&mut reports, &tally);
    StreamWireCodec::append_seen(&mut reports, 8, 64);

    let mut pkt = Vec::new();
    StreamWireCodec::report_part(&mut pkt, &reports);
    StreamWireCodec::append_uvarint(&mut pkt, 16_385);
    StreamWireCodec::append_uvarint(&mut pkt, 128);
    StreamWireCodec::append_windows(&mut pkt, 8 << 20, 32 << 20);
    StreamWireCodec::append_open(&mut pkt, 1, "example.com:443");
    StreamWireCodec::append_stream(&mut pkt, 1, 0, b"hello", true);
    StreamWireCodec::append_max_data(&mut pkt, 0, 32 << 20);
    StreamWireCodec::append_reset(&mut pkt, 3, 4);
    StreamWireCodec::append_ack_freq(&mut pkt, 7, 4, 2500);
    StreamWireCodec::append_datagram(&mut pkt, 1, b"quic-dgram");
    StreamWireCodec::append_ping(&mut pkt);
    StreamWireCodec::append_member(&mut pkt, 12, 12);

    let (pn, below, frames) = StreamWireCodec::parse_packet(&pkt).expect("parse rc.3 packet");
    assert_eq!(pn, 16_385);
    assert_eq!(below, 128);
    assert_eq!(frames.len(), 11);
    assert_eq!(frames[0].tally.as_ref(), Some(&tally));
    assert_eq!((frames[1].off, frames[1].max), (8, 64));
    assert_eq!(frames[2].frame_type, StreamFrameType::Windows);
    assert_eq!(frames[3].addr, "example.com:443");
    assert_eq!(frames[4].data, b"hello");
    assert!(frames[4].fin);
    assert_eq!(frames[8].data, b"quic-dgram");
    assert_eq!(frames[10].frame_type, StreamFrameType::Member);

    // 2. Arrivals OOO lateness & LossShare 64-packet 3-sigma regime-shift reset
    let t0 = Instant::now();
    let mut arr = Arrivals::new();
    arr.add(1, 1200, t0, true);
    arr.add(3, 1200, t0 + Duration::from_millis(5), true);
    assert!(arr.settle(t0 + Duration::from_millis(5))); // pn=2 missing -> settled=4, lost=true
    assert_eq!(arr.settled, 4);
    assert_eq!(arr.missing, 1);
    // Late arrival of pn=2 20ms after pn=3 records 20ms lateness and decrements missing
    arr.add(2, 1200, t0 + Duration::from_millis(25), true);
    assert_eq!(arr.missing, 0);
    assert_eq!(arr.lateness(), Duration::from_millis(20));
    arr.add(5, 1200, t0 + Duration::from_millis(30), true);
    assert!(!arr.settle(t0 + Duration::from_millis(40))); // within 20ms wait, pn=4 not yet lost
    assert!(arr.settle(t0 + Duration::from_millis(55))); // past 20ms wait, pn=4 settled as missing

    let mut ls = LossShare::default();
    ls.fates(512, 384); // 75% burst loss
    assert!(ls.share > 0.70);
    ls.fates(128, 6); // sudden drop to ~4.7% loss -> 3-sigma reset within 64..128 packets!
    assert!(ls.share < 0.12, "LossShare failed to reset after regime shift: {}", ls.share);
    assert!(covered(0.20, 4, 0, 12) > 0.97);
    assert_eq!(STRIPE_MAX, 256);

    // 3. StreamByteQueue chunked FIFO + append_at + push_front
    let mut bq = StreamByteQueue::new();
    bq.push(b"abc".to_vec());
    bq.push(b"defgh".to_vec());
    let mut out = Vec::new();
    bq.append_at(&mut out, 2, 4);
    assert_eq!(&out, b"cdef");
    assert_eq!(bq.read(4), b"abcd");
    bq.push_front(b"XY".to_vec());
    assert_eq!(bq.read(10), b"XYefgh");
    assert!(bq.is_empty());

    // 4. StreamBBR startup -> drain -> probeBW & uncapped random-loss compensation
    let mut bbr = StreamBBR::new(1200, t0);
    assert_eq!(bbr.mode, BbrMode::Startup);
    let mut delivered = 0u64;
    for r in 1..=8u64 {
        let now = t0 + Duration::from_millis(r * 40);
        let prior = delivered;
        delivered += 100_000;
        bbr.on_ack(
            now,
            delivered,
            RateSample {
                rate: 10_000_000.0,
                prior_delivered: prior,
                app_limited: false,
                rtt: 0.040,
            },
            100_000,
        );
    }
    assert!(bbr.filled);
    bbr.fate_of(0, 45_000.0, 55_000.0); // 55% non-congestive random loss (past old 40% cap!)
    assert!(bbr.loss_factor() > 2.20);

    // 5. Synthetic rc.3 2-half stripe rebuild on StreamConn receiver
    let sent_from_conn = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let sent_cap = Arc::clone(&sent_from_conn);
    let mut sc_cfg = StreamConfig::new(
        Arc::new(move |p: &[u8]| {
            sent_cap.lock().push(p.to_vec());
            true
        }),
        Arc::new(|| 1280),
    );
    sc_cfg.idle_timeout_s = 0.0;
    sc_cfg.keepalive_s = 0.0;
    let sc = StreamConn::new(sc_cfg, &tokio::runtime::Handle::current());
    let stream = sc.open("stripe.test:80").expect("open");

    let mut p1 = Vec::new();
    StreamWireCodec::append_uvarint(&mut p1, 1); // pn=1
    StreamWireCodec::append_uvarint(&mut p1, 0); // below=0 (watermark=1)
    StreamWireCodec::append_stream(&mut p1, stream.id(), 0, b"first-chunk-", false);
    StreamWireCodec::append_member(&mut p1, 0, 0);

    let mut p2 = Vec::new();
    StreamWireCodec::append_uvarint(&mut p2, 2); // pn=2
    StreamWireCodec::append_uvarint(&mut p2, 1); // below=1 (watermark=1)
    StreamWireCodec::append_stream(&mut p2, stream.id(), 12, b"rebuilt-rc3!!", true);
    StreamWireCodec::append_member(&mut p2, 1, 1);

    let mut halves = Vec::new();
    for pkt_bytes in [&p1, &p2] {
        let h = pkt_bytes.len().div_ceil(2);
        halves.push(pkt_bytes[..h].to_vec());
        halves.push(pkt_bytes[h..].to_vec());
    }
    let blk = FECBlock::new(&halves);
    let mut rep_pkts = Vec::new();
    for r in 0..2 {
        let (seed, sym) = blk.repair(r);
        let mut rp = Vec::new();
        StreamWireCodec::append_uvarint(&mut rp, 3 + r as u64);
        StreamWireCodec::append_uvarint(&mut rp, 2 + r as u64);
        StreamWireCodec::append_repair(&mut rp, 1, 1, 2, seed, &sym);
        rep_pkts.push(rp);
    }

    // Deliver p1 + both repairs (p2 is LOST!)
    sc.receive_batch(vec![p1, rep_pkts[0].clone(), rep_pkts[1].clone()]);
    let mut got = Vec::new();
    loop {
        let chunk = stream
            .read(4096, Some(Duration::from_secs(2)))
            .await
            .expect("read rebuilt stream");
        if chunk.is_empty() {
            break;
        }
        got.extend_from_slice(&chunk);
    }
    assert_eq!(&got, b"first-chunk-rebuilt-rc3!!");

    let mut saw_tally_whole = false;
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        saw_tally_whole = sent_from_conn.lock().iter().any(|wire| {
            StreamWireCodec::parse_packet(wire)
                .map(|(_, _, fs)| {
                    fs.iter().any(|f| {
                        f.tally
                            .as_ref()
                            .is_some_and(|t| t.next >= 3 || t.stripes.iter().any(|s| s.whole))
                    })
                })
                .unwrap_or(false)
        });
        if sc.stats().rebuilt == 1 && saw_tally_whole {
            break;
        }
    }
    assert_eq!(sc.stats().rebuilt, 1);
    assert!(saw_tally_whole, "expected receiver to emit rc.3 fTally report announcing whole stripe");
    stream.close();
    sc.close();
}

#[derive(Deserialize)]
struct InteropPorts {
    udp_port: u16,
    lossy_port: u16,
    #[serde(default)]
    lossy14_bidir_port: u16,
    #[serde(default)]
    lossy30_port: u16,
    #[serde(default)]
    no_stream_port: u16,
    tls_port: u16,
    sni: String,
    #[serde(default)]
    tcp_echo_addr: String,
    #[serde(default)]
    tcp_bulk_addr: String,
}

#[allow(clippy::too_many_arguments)]
fn make_synthetic_tcp_packet(
    src_ip: u32,
    src_port: u16,
    dst_ip: u32,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let total_len = 20 + tcp_len;
    let mut buf = vec![0u8; total_len];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    buf[8] = 64;
    buf[9] = 6;
    buf[12..16].copy_from_slice(&src_ip.to_be_bytes());
    buf[16..20].copy_from_slice(&dst_ip.to_be_bytes());
    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    buf[24..28].copy_from_slice(&seq.to_be_bytes());
    buf[28..32].copy_from_slice(&ack.to_be_bytes());
    buf[32] = 0x50;
    buf[33] = flags;
    buf[34..36].copy_from_slice(&window.to_be_bytes());
    if !payload.is_empty() {
        buf[40..40 + payload.len()].copy_from_slice(payload);
    }
    buf
}

fn make_fake_ipv4(seq: u32, payload_size: usize) -> Vec<u8> {
    let mut b = vec![0u8; 20 + payload_size];
    b[0] = 0x45;
    let total = b.len() as u16;
    b[2..4].copy_from_slice(&total.to_be_bytes());
    b[8] = 64;
    b[9] = 17;
    b[12..16].copy_from_slice(&[10, 9, 0, 42]);
    b[16..20].copy_from_slice(&[1, 1, 1, 1]);
    b[20..24].copy_from_slice(&seq.to_be_bytes());
    for (i, slot) in b[24..].iter_mut().enumerate() {
        *slot = (seq as usize).wrapping_add(24 + i) as u8;
    }
    b
}

fn extract_seq(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < 24 {
        return None;
    }
    Some(u32::from_be_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]))
}

/// Transparent multi-source-port UDP packet counter tap for verifying 8-second 0 Hz idle (`tx=0, rx=0`).
async fn spawn_udp_counter_tap(
    target: SocketAddr,
) -> (
    u16,
    Arc<AtomicU64>,
    Arc<AtomicU64>,
    Arc<tokio::sync::Notify>,
) {
    let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let local_port = front.local_addr().unwrap().port();
    let tx_pkts = Arc::new(AtomicU64::new(0));
    let rx_pkts = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(tokio::sync::Notify::new());

    let front_loop = Arc::clone(&front);
    let tx_c = Arc::clone(&tx_pkts);
    let rx_c = Arc::clone(&rx_pkts);
    let stop_loop = Arc::clone(&stop);

    tokio::spawn(async move {
        let mut flows: HashMap<SocketAddr, Arc<tokio::net::UdpSocket>> = HashMap::new();
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = stop_loop.notified() => break,
                res = front_loop.recv_from(&mut buf) => {
                    let Ok((n, client_addr)) = res else { break; };
                    tx_c.fetch_add(1, Ordering::Relaxed);
                    let back = if let Some(b) = flows.get(&client_addr) {
                        Arc::clone(b)
                    } else {
                        let b = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        b.connect(target).await.unwrap();
                        let b_read = Arc::clone(&b);
                        let f_write = Arc::clone(&front_loop);
                        let rx_inner = Arc::clone(&rx_c);
                        let stop_inner = Arc::clone(&stop_loop);
                        tokio::spawn(async move {
                            let mut rbuf = vec![0u8; 65535];
                            loop {
                                tokio::select! {
                                    _ = stop_inner.notified() => break,
                                    r = b_read.recv(&mut rbuf) => {
                                        let Ok(rn) = r else { break; };
                                        rx_inner.fetch_add(1, Ordering::Relaxed);
                                        let _ = f_write.send_to(&rbuf[..rn], client_addr).await;
                                    }
                                }
                            }
                        });
                        flows.insert(client_addr, Arc::clone(&b));
                        b
                    };
                    let _ = back.send(&buf[..n]).await;
                }
            }
        }
    });

    (local_port, tx_pkts, rx_pkts, stop)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_end_to_end_rust_vs_real_go_interopserver() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tsubasa_dir = manifest
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("third_party/tsubasa");
    if !tsubasa_dir.join("tools/interopserver/main.go").exists() {
        eprintln!("[SKIP] third_party/tsubasa/tools/interopserver not found");
        return;
    }

    let mut child = Command::new("go")
        .current_dir(&tsubasa_dir)
        .args([
            "run",
            "./tools/interopserver",
            "-password",
            "yamabiko-test-secret",
            "-drop-every",
            "7",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn go interopserver");

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut first_line = String::new();
    reader
        .read_line(&mut first_line)
        .expect("read interopserver ports");
    let ports: InteropPorts =
        serde_json::from_str(first_line.trim()).expect("parse interop ports");

    let psk_hex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039".to_string();
    let handle = tokio::runtime::Handle::current();

    let make_cfg = |name: &str, port: u16, paths: usize| TunnelConfig {
        name: name.into(),
        server: format!("127.0.0.1:{port}"),
        psk_hex: psk_hex.clone(),
        tun_addr: "10.9.0.42/24".into(),
        tun_mtu: 1280,
        transport: "udp".into(),
        tcp_sni: String::new(),
        tcp_insecure: false,
        port_hop: String::new(),
        port_hop_interval: "120s".into(),
        paths,
        obfs_enabled: true,
        obfs_prefix: "quic".into(),
        fec_enabled: true,
        fec_gen: 8,
        fec_min: 2,
        fec_max: 4,
        fec_target: 0.001,
        fec_harq: true,
        reorder: true,
        keepalive: "25s".into(),
        dns: vec!["1.1.1.1".into()],
        max_wire: 1360,
        routing_policy: "rule".into(),
    };

    // A. 0% Loss UDP + QUIC + 4-path + FEC + HARQ + CAP_STREAM negotiation
    {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        engine
            .start(
                make_cfg("Go-UDP-4Path", ports.udp_port, 4),
                Arc::new(move |pkts| {
                    let mut m = rec_cb.lock();
                    for p in pkts {
                        if let Some(seq) = extract_seq(&p) {
                            m.insert(seq, p);
                        }
                    }
                    if m.len() >= 80 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("UDP start");

        assert!(
            !engine.has_active_stream_conn(),
            "lazy StreamConn: no StreamConn must exist before first TCP stream"
        );
        let mut sent = HashMap::new();
        for i in 0..80u32 {
            let p = make_fake_ipv4(i, 200);
            sent.insert(i, p.clone());
            engine.push_packets(&[p]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        let got = received.lock().clone();
        let snap = engine.telemetry_snapshot();
        let streams_ok = engine.streams_available();
        engine.stop();
        assert_eq!(got.len(), 80);
        for (k, v) in &sent {
            assert_eq!(got.get(k), Some(v));
        }
        assert_eq!(snap.version, "3.0.1-rust");
        assert_eq!(snap.transport, "udp+bbr");
        assert!(streams_ok, "rc.3 CAP_STREAM (1<<3) must be negotiated against Go 1.3.0-yamabiko");
        assert_eq!(snap.paths.len(), 4);
    }

    // B. 14% Loss Packet-Mode GF(256) FEC + HARQ Recovery
    {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashSet::<u32>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        engine
            .start(
                make_cfg("Go-UDP-Lossy", ports.lossy_port, 1),
                Arc::new(move |pkts| {
                    let mut s = rec_cb.lock();
                    for p in pkts {
                        if let Some(seq) = extract_seq(&p) {
                            s.insert(seq);
                        }
                    }
                    if s.len() >= 64 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("Lossy UDP start");

        for i in 0..64u32 {
            engine.push_packets(&[make_fake_ipv4(i, 180)]);
            if i % 8 == 7 {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(6), notify.notified()).await;
        let got_len = received.lock().len();
        let snap = engine.telemetry_snapshot();
        engine.stop();
        assert_eq!(got_len, 64, "expected 64/64 recovered under 14% loss");
        assert!(snap.stats.recovered > 0);
    }

    // C. TCP/TLS StreamServer Fallback
    {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        let mut cfg = make_cfg("Go-TCP-TLS", ports.tls_port, 1);
        cfg.transport = "tcp".into();
        cfg.tcp_sni = ports.sni.clone();
        cfg.tcp_insecure = true;
        cfg.obfs_enabled = false;
        cfg.obfs_prefix = "none".into();
        cfg.fec_enabled = false;
        cfg.fec_harq = false;
        cfg.reorder = false;

        engine
            .start(
                cfg,
                Arc::new(move |pkts| {
                    let mut m = rec_cb.lock();
                    for p in pkts {
                        if let Some(seq) = extract_seq(&p) {
                            m.insert(seq, p);
                        }
                    }
                    if m.len() >= 40 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("TCP/TLS start");

        let mut sent = HashMap::new();
        for i in 0..40u32 {
            let p = make_fake_ipv4(i, 300);
            sent.insert(i, p.clone());
            engine.push_packets(&[p]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        let got = received.lock().clone();
        let snap = engine.telemetry_snapshot();
        engine.stop();
        assert_eq!(got.len(), 40);
        assert_eq!(snap.transport, "tcp/tls");
    }

    // D. Graceful Backward-Compatible Fallback when Server Lacks CAP_STREAM (`no_stream_port`)
    if ports.no_stream_port != 0 {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashSet::<u32>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        engine
            .start(
                make_cfg("Go-NoStream-Fallback", ports.no_stream_port, 2),
                Arc::new(move |pkts| {
                    let mut s = rec_cb.lock();
                    for p in pkts {
                        if let Some(seq) = extract_seq(&p) {
                            s.insert(seq);
                        }
                    }
                    if s.len() >= 32 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("No-stream UDP start");

        assert!(
            !engine.streams_available(),
            "streams_available must be false when peer lacks CAP_STREAM"
        );
        assert!(matches!(
            engine.open_stream("127.0.0.1:80"),
            Err(StreamError::Unavailable)
        ));
        for i in 0..32u32 {
            engine.push_packets(&[make_fake_ipv4(i, 160)]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        let got_len = received.lock().len();
        engine.stop();
        assert_eq!(got_len, 32, "direct IP-over-UDP fallback must carry all 32 datagrams");
        println!("[PASS] Graceful fallback to direct IP-over-UDP packet mode when peer lacks CAP_STREAM");
    }

    // E. Native Rust rc.3 Stripe-Streams <-> Real Go rc.3 across 0% (single StreamConn over steady path),
    //    14% Bidirectional Loss, and 30% Bidirectional Loss!
    if !ports.tcp_echo_addr.is_empty() && !ports.tcp_bulk_addr.is_empty() {
        // E-1: 0% Loss Single Per-Session StreamConn Verification (lazy init + 4 concurrent multiplexed streams)
        {
            let engine = TsubasaEngine::new(handle.clone());
            engine
                .start(make_cfg("Go-Streams-Steady-0Pct", ports.udp_port, 4), Arc::new(|_| {}))
                .await
                .expect("steady streams start");
            assert!(!engine.has_active_stream_conn());

            // Single lone stream -> lazily instantiates the single StreamConn!
            let lone = engine.open_stream(&ports.tcp_echo_addr).expect("open lone");
            assert!(
                engine.has_active_stream_conn(),
                "single stream must lazily initialize the single per-session StreamConn"
            );
            let lone_msg = b"rc3-single-stream-conn-steady-path".to_vec();
            lone.write(&lone_msg).await.unwrap();
            lone.close_write();
            let got = lone.read(4096, Some(Duration::from_secs(5))).await.unwrap();
            assert_eq!(got, lone_msg);
            lone.close();
            tokio::time::sleep(Duration::from_millis(50)).await;

            let mut concurrent = Vec::new();
            for k in 0..4usize {
                let s = engine
                    .open_stream(&ports.tcp_bulk_addr)
                    .expect("open concurrent stream");
                let stream_bytes = (64 + k * 8) * 1024;
                s.write(&(stream_bytes as u32).to_be_bytes()).await.unwrap();
                concurrent.push((k, s, stream_bytes));
            }
            assert!(
                engine.has_active_stream_conn(),
                "4 concurrent streams must multiplex onto the single per-session StreamConn"
            );
            for (k, s, expected_len) in concurrent {
                let mut acc = Vec::with_capacity(expected_len);
                loop {
                    let c = s.read(65536, Some(Duration::from_secs(8))).await.unwrap();
                    if c.is_empty() {
                        break;
                    }
                    acc.extend_from_slice(&c);
                }
                s.close();
                assert_eq!(acc.len(), expected_len, "concurrent stream {k} length mismatch");
                for (i, &b) in acc.iter().enumerate() {
                    let want = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
                    assert_eq!(b, want, "concurrent stream {k} byte mismatch at {i}");
                }
            }
            engine.stop();
            println!("[PASS] Rust rc.3 single per-session StreamConn on steady path (1 lone + 4 concurrent multiplexed)");
        }

        // E-2: 14% Bidirectional Loss (4 paths): 256 KiB bidirectional upload+echo + 2 MiB bulk download!
        let port_14 = if ports.lossy14_bidir_port != 0 {
            ports.lossy14_bidir_port
        } else {
            ports.lossy_port
        };
        {
            let engine = TsubasaEngine::new(handle.clone());
            engine
                .start(
                    make_cfg("Go-Streams-14Pct-Bidir", port_14, 4),
                    Arc::new(|_| {}),
                )
                .await
                .expect("14% bidir streams start");
            assert!(engine.streams_available());

            let up_size = 256 * 1024usize;
            let up_payload: Vec<u8> = (0..up_size)
                .map(|i| ((i.wrapping_mul(131).wrapping_add(7)) & 0xFF) as u8)
                .collect();
            let echo_ip = ports.tcp_echo_addr.split(':').next().unwrap();
            let echo_ln = tokio::net::TcpListener::bind(format!("{echo_ip}:0"))
                .await
                .expect("bind 256 KiB echo listener");
            let echo_256k_addr = echo_ln.local_addr().unwrap().to_string();
            let (drained_tx, drained_rx) = tokio::sync::oneshot::channel::<()>();
            let expected_upload = up_payload.clone();
            let echo_srv_task = tokio::spawn(async move {
                let (mut sock, _) = echo_ln.accept().await.expect("accept 256 KiB echo");
                let mut uploaded = Vec::with_capacity(expected_upload.len());
                tokio::io::AsyncReadExt::read_to_end(&mut sock, &mut uploaded)
                    .await
                    .expect("read uploaded 256 KiB");
                assert_eq!(uploaded, expected_upload);
                tokio::io::AsyncWriteExt::write_all(&mut sock, &uploaded)
                    .await
                    .expect("write echoed 256 KiB");
                let _ = drained_rx.await;
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut sock).await;
            });

            let up_stream = engine.open_stream(&echo_256k_addr).unwrap();
            let up_writer = up_stream.clone();
            let up_data = up_payload.clone();
            let write_task = tokio::spawn(async move {
                up_writer.write(&up_data).await.expect("write 256 KiB");
                up_writer.close_write();
            });
            let mut echoed_256k = Vec::with_capacity(up_size);
            while echoed_256k.len() < up_size {
                let chunk = up_stream
                    .read(32768, Some(Duration::from_secs(12)))
                    .await
                    .expect("read 256 KiB echo");
                if chunk.is_empty() {
                    break;
                }
                echoed_256k.extend_from_slice(&chunk);
            }
            let _ = drained_tx.send(());
            let eof_chunk = up_stream
                .read(4096, Some(Duration::from_secs(5)))
                .await
                .unwrap();
            assert!(eof_chunk.is_empty());
            write_task.await.unwrap();
            echo_srv_task.await.unwrap();
            up_stream.close();
            assert_eq!(echoed_256k, up_payload);

            // 2 MiB bulk download over 14% bidirectional loss
            let bulk_size: usize = 2 * 1024 * 1024;
            let bulk_stream = engine.open_stream(&ports.tcp_bulk_addr).unwrap();
            let t0 = Instant::now();
            bulk_stream
                .write(&(bulk_size as u32).to_be_bytes())
                .await
                .unwrap();
            let mut received = Vec::with_capacity(bulk_size);
            while received.len() < bulk_size {
                let chunk = bulk_stream
                    .read(65536, Some(Duration::from_secs(15)))
                    .await
                    .expect("read 2 MiB bulk over 14% bidir loss");
                if chunk.is_empty() {
                    break;
                }
                received.extend_from_slice(&chunk);
            }
            let elapsed_ms = t0.elapsed().as_millis().max(1);
            bulk_stream.close();
            assert_eq!(received.len(), bulk_size);
            for (i, &b) in received.iter().enumerate() {
                let expected = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
                assert_eq!(b, expected, "2 MiB bulk mismatch at offset {i}");
            }
            let st = engine.stream_stats().expect("stream stats");
            assert!(st.rebuilt > 0, "expected rc.3 stripe rebuilds under 14% loss");
            let mbps = (received.len() as f64 * 8.0) / (elapsed_ms as f64 * 1000.0);
            println!(
                "[PASS] Rust rc.3 Stripe-Streams 256 KiB bidir + 2 MiB bulk over 14% bidir loss: {}ms ({:.1} Mbps, rebuilt={}, repairs_sent={}, lost={})",
                elapsed_ms, mbps, st.rebuilt, st.repairs, st.lost
            );
            engine.stop();
        }

        // E-3: 30% Bidirectional Loss (`lossy30_port`): 128 KiB bidirectional upload+echo + 1 MiB bulk download!
        if ports.lossy30_port != 0 {
            let engine = TsubasaEngine::new(handle.clone());
            engine
                .start(
                    make_cfg("Go-Streams-30Pct-Bidir", ports.lossy30_port, 2),
                    Arc::new(|_| {}),
                )
                .await
                .expect("30% bidir streams start");

            let up_size = 128 * 1024usize;
            let up_payload: Vec<u8> = (0..up_size)
                .map(|i| ((i.wrapping_mul(97).wrapping_add(23)) & 0xFF) as u8)
                .collect();
            let echo_ip = ports.tcp_echo_addr.split(':').next().unwrap();
            let echo_ln = tokio::net::TcpListener::bind(format!("{echo_ip}:0"))
                .await
                .unwrap();
            let echo_128k_addr = echo_ln.local_addr().unwrap().to_string();
            let (drained_tx, drained_rx) = tokio::sync::oneshot::channel::<()>();
            let expected_upload = up_payload.clone();
            let echo_srv_task = tokio::spawn(async move {
                let (mut sock, _) = echo_ln.accept().await.unwrap();
                let mut uploaded = Vec::with_capacity(expected_upload.len());
                tokio::io::AsyncReadExt::read_to_end(&mut sock, &mut uploaded)
                    .await
                    .unwrap();
                assert_eq!(uploaded, expected_upload);
                tokio::io::AsyncWriteExt::write_all(&mut sock, &uploaded)
                    .await
                    .unwrap();
                let _ = drained_rx.await;
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut sock).await;
            });

            let up_stream = engine.open_stream(&echo_128k_addr).unwrap();
            let up_writer = up_stream.clone();
            let up_data = up_payload.clone();
            let write_task = tokio::spawn(async move {
                up_writer
                    .write(&up_data)
                    .await
                    .expect("write 128 KiB over 30% loss");
                up_writer.close_write();
            });
            let mut echoed_128k = Vec::with_capacity(up_size);
            while echoed_128k.len() < up_size {
                let chunk = up_stream
                    .read(32768, Some(Duration::from_secs(20)))
                    .await
                    .expect("read 128 KiB echo over 30% loss");
                if chunk.is_empty() {
                    break;
                }
                echoed_128k.extend_from_slice(&chunk);
            }
            let _ = drained_tx.send(());
            let _ = up_stream.read(4096, Some(Duration::from_secs(5))).await;
            write_task.await.unwrap();
            echo_srv_task.await.unwrap();
            up_stream.close();
            assert_eq!(echoed_128k, up_payload);

            // 1 MiB bulk download over 30% bidirectional loss
            let bulk_size: usize = 1024 * 1024;
            let bulk_stream = engine.open_stream(&ports.tcp_bulk_addr).unwrap();
            let t0 = Instant::now();
            bulk_stream
                .write(&(bulk_size as u32).to_be_bytes())
                .await
                .unwrap();
            let mut received = Vec::with_capacity(bulk_size);
            while received.len() < bulk_size {
                let chunk = bulk_stream
                    .read(65536, Some(Duration::from_secs(20)))
                    .await
                    .expect("read 1 MiB bulk over 30% bidir loss");
                if chunk.is_empty() {
                    break;
                }
                received.extend_from_slice(&chunk);
            }
            let elapsed_ms = t0.elapsed().as_millis().max(1);
            bulk_stream.close();
            assert_eq!(received.len(), bulk_size);
            for (i, &b) in received.iter().enumerate() {
                let expected = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
                assert_eq!(b, expected, "1 MiB 30%-loss bulk mismatch at offset {i}");
            }
            let st = engine.stream_stats().expect("stream stats");
            assert!(st.rebuilt > 0, "expected rc.3 stripe rebuilds under 30% loss");
            println!(
                "[PASS] Rust rc.3 Stripe-Streams 128 KiB bidir + 1 MiB bulk over 30% bidir loss: {}ms (rebuilt={}, repairs_sent={}, lost={})",
                elapsed_ms, st.rebuilt, st.repairs, st.lost
            );
            engine.stop();
        }
    }

    // F. LocalTCPBridge Raw IPv4 TCP -> TsubasaStream -> Real Go 1.3.0-yamabiko Echo Server
    if !ports.tcp_echo_addr.is_empty() {
        if let Some((ip_s, port_s)) = ports.tcp_echo_addr.rsplit_once(':') {
            if let (Ok(dst_ip_v4), Ok(dst_port)) = (ip_s.parse::<Ipv4Addr>(), port_s.parse::<u16>())
            {
                let engine = TsubasaEngine::new(handle.clone());
                let src_ip: u32 = u32::from(Ipv4Addr::new(10, 9, 0, 42));
                let src_port: u16 = 54321;
                let dst_ip: u32 = u32::from(dst_ip_v4);
                let client_isn: u32 = 1000;
                let expected_payload =
                    b"LocalTCPBridge-TUN-to-rc3-Stripe-Stream-100%-Native-Rust!".to_vec();

                struct BridgeState {
                    syn_ack_seq: Option<u32>,
                    received_payload: Vec<u8>,
                }
                let b_state = Arc::new(Mutex::new(BridgeState {
                    syn_ack_seq: None,
                    received_payload: Vec::new(),
                }));
                let syn_notify = Arc::new(tokio::sync::Notify::new());
                let data_notify = Arc::new(tokio::sync::Notify::new());

                let bs_cb = Arc::clone(&b_state);
                let sn_cb = Arc::clone(&syn_notify);
                let dn_cb = Arc::clone(&data_notify);
                let exp_len = expected_payload.len();
                engine
                    .start(
                        make_cfg("Go-TCPBridge", ports.udp_port, 2),
                        Arc::new(move |pkts| {
                            for pkt in pkts {
                                if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
                                    continue;
                                }
                                let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                                let tcp_hdr = (((pkt[ihl + 12] >> 4) & 0x0F) as usize) * 4;
                                let flags = pkt[ihl + 13];
                                let seq = u32::from_be_bytes([
                                    pkt[ihl + 4],
                                    pkt[ihl + 5],
                                    pkt[ihl + 6],
                                    pkt[ihl + 7],
                                ]);
                                let ip_total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
                                let pay_off = ihl + tcp_hdr;
                                let payload = if ip_total > pay_off && ip_total <= pkt.len() {
                                    &pkt[pay_off..ip_total]
                                } else {
                                    &[]
                                };

                                let (sig_syn, sig_data) = {
                                    let mut st = bs_cb.lock();
                                    let mut s1 = false;
                                    let mut s2 = false;
                                    if (flags & 0x12) == 0x12 && st.syn_ack_seq.is_none() {
                                        st.syn_ack_seq = Some(seq);
                                        s1 = true;
                                    }
                                    if !payload.is_empty() {
                                        let prev = st.received_payload.len();
                                        st.received_payload.extend_from_slice(payload);
                                        if prev < exp_len && st.received_payload.len() >= exp_len {
                                            s2 = true;
                                        }
                                    }
                                    (s1, s2)
                                };
                                if sig_syn {
                                    sn_cb.notify_one();
                                }
                                if sig_data {
                                    dn_cb.notify_one();
                                }
                            }
                        }),
                    )
                    .await
                    .expect("TCPBridge start");

                engine.push_packets(&[make_synthetic_tcp_packet(
                    src_ip, src_port, dst_ip, dst_port, client_isn, 0, 0x02, 65535, &[],
                )]);
                let _ = tokio::time::timeout(Duration::from_secs(3), syn_notify.notified()).await;
                let srv_seq = b_state.lock().syn_ack_seq.expect("expected SYN-ACK");

                engine.push_packets(&[make_synthetic_tcp_packet(
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    client_isn.wrapping_add(1),
                    srv_seq.wrapping_add(1),
                    0x19,
                    65535,
                    &expected_payload,
                )]);
                let _ = tokio::time::timeout(Duration::from_secs(5), data_notify.notified()).await;
                let got_payload = b_state.lock().received_payload.clone();
                engine.stop();
                assert_eq!(got_payload, expected_payload);
                println!(
                    "[PASS] Rust LocalTCPBridge -> rc.3 TsubasaStream -> Go 1.3.0-yamabiko ({} B)",
                    got_payload.len()
                );
            }
        }
    }

    // G. Live Full-Stack 8-Second Strict 0 Hz Idle Redline (`tx = 0, rx = 0` over 8.0s!)
    // Uses `paths = 1` against pure upstream Go `v1.0.0-rc.3` (whose multipath `probeIdle` is 5s)
    // to verify StreamConn + keepalive + FEC-adapt emit zero idle packets for 8 full seconds.
    if !ports.tcp_echo_addr.is_empty() {
        let target: SocketAddr = format!("127.0.0.1:{}", ports.udp_port).parse().unwrap();
        let (tap_port, tx_pkts, rx_pkts, tap_stop) = spawn_udp_counter_tap(target).await;

        let engine = TsubasaEngine::new(handle.clone());
        engine
            .start(
                make_cfg("Go-8s-ZeroHz-Idle", tap_port, 1),
                Arc::new(|_| {}),
            )
            .await
            .expect("ZeroHz tap start");

        let s = engine
            .open_stream(&ports.tcp_echo_addr)
            .expect("open idle-check stream");
        let data = vec![0x42u8; 2048];
        s.write(&data).await.unwrap();
        s.close_write();
        let mut echoed = Vec::with_capacity(data.len());
        loop {
            let chunk = s.read(32768, Some(Duration::from_secs(5))).await.unwrap();
            if chunk.is_empty() {
                break;
            }
            echoed.extend_from_slice(&chunk);
        }
        assert_eq!(echoed, data);
        s.close();

        // Allow 1.0s markDelay watermark ping + 2.0s multipath busy tail + 0.25s final ACK to settle.
        tokio::time::sleep(Duration::from_millis(3700)).await;

        tx_pkts.store(0, Ordering::SeqCst);
        rx_pkts.store(0, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(8)).await;
        let idle_tx = tx_pkts.load(Ordering::SeqCst);
        let idle_rx = rx_pkts.load(Ordering::SeqCst);

        engine.stop();
        tap_stop.notify_waiters();

        assert_eq!(
            (idle_tx, idle_rx),
            (0, 0),
            "8-second 0 Hz idle redline violated! Expected (tx=0, rx=0), got (tx={idle_tx}, rx={idle_rx})"
        );
        println!("[PASS] Live Full-Stack 8-Second Strict 0 Hz Idle Verified: tx=0, rx=0!");
    }

    let _ = child.kill();
    let _ = child.wait();
}
