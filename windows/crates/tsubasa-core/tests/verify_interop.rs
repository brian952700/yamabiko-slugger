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
use tsubasa_core::crypto::mlkem768::DecapsulationKey768;
use tsubasa_core::faketcp::{
    AutoIn, AutoPhase, AutoWire, FakeTcpEndpoint, RecordShaper, SynGate,
};
use tsubasa_core::mimic::{
    chrome_quic_template, chrome_tls_template, MimicClientHandshake, MimicDataShaper, MimicServer,
    WireShaper, DEFAULT_SHAPE,
};
use tsubasa_core::stream::bbr::{AckReport, PathEstimator};
use tsubasa_core::stream::stripe::{covered, LossShare, STRIPE_MAX};
use tsubasa_core::stream::tally::{Arrivals, HeldStripe, Tally};
use tsubasa_core::stream::wire::{StreamByteQueue, StreamFrameType, StreamWireCodec};
use tsubasa_core::wire::{FIELD_HOPS, FIELD_REPORT};
use tsubasa_core::{
    decode_hex, derive_psk_hex, encode_hex, fec_rebuild, gf_kernel_name, AckPayload, BlockRepair,
    DropWindow, FECBlock, FECDecoder, FECEncoder, FrameCodec, FrameError, FrameType, HopStatus,
    HybridInitiator, LinkEvent, NodeConfig, ObfsMode, Obfuscator, Refuser6, ReorderBuffer,
    RepairMeta, ReplayVerdict, ReplayWindow, SizingParams, SizingPolicy, SplitRules, StreamConfig,
    StreamConn, StreamError, TsubasaCryptoError, TsubasaEngine, TsubasaEngineError,
    TsubasaInitiator, TsubasaLink, TsubasaResponder, TunnelConfig, CAP_DATAGRAM, CAP_HOPS, CAP_PQ,
    CAP_STREAM, FLAG_FIELDS, FLAG_WANT, MIN_PROTOCOL_VERSION, PROTOCOL_VERSION,
};

#[test]
fn golden_vectors_vs_go_and_split_rules() {
    assert_eq!(TsubasaEngine::ENGINE_VERSION, "3.3.0-rust");
    assert_eq!(PROTOCOL_VERSION, 2);
    assert_eq!(MIN_PROTOCOL_VERSION, 2);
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
    assert_eq!(CAP_HOPS, 1 << 6);

    let init = TsubasaInitiator::new(&psk, CAP_STREAM | CAP_DATAGRAM).unwrap();
    let init_wire = init.make_hello().unwrap();
    assert!(
        (128..=280).contains(&init_wire.len()),
        "unexpected Wire v2 Init length {}",
        init_wire.len()
    );
    let resp = TsubasaResponder::new(&psk, CAP_HOPS).unwrap();
    let (resp_wire, srv_sess) = resp.accept(&init_wire).unwrap();
    let cli_sess = init.finish(&resp_wire).unwrap();
    assert!(!cli_sess.has_capability(CAP_STREAM));
    assert!(cli_sess.peer_announced(CAP_HOPS));
    assert!(srv_sess.peer_announced(CAP_STREAM));
    let w0 = srv_sess.seal(0, b"pkt0");
    let _w1 = srv_sess.seal(0, b"pkt1");
    let w2 = srv_sess.seal(0, b"pkt2");
    let _ = cli_sess.open_packet(&w0).unwrap();
    let _ = cli_sess.open_packet(&w2).unwrap();
    assert_eq!(cli_sess.arrived(), (2, 3));

    // Wire v2 sid=0 version refusal against a v1-only responder (Speak(1, 1)).
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut v1_resp = TsubasaResponder::new(&psk, 0).unwrap();
    v1_resp.speak(1, 1);
    let (refusal_wire, opt_sess) = v1_resp.accept_or_refuse_at(&init_wire, now_unix).unwrap();
    assert!(opt_sess.is_none());
    assert!(refusal_wire.len() >= 32 + 16);
    assert!(matches!(
        init.finish(&refusal_wire),
        Err(TsubasaCryptoError::UnsupportedVersion {
            peer_min: 1,
            peer_max: 1
        })
    ));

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
            r: 0,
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
            r: 1,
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

    // Wire v2 FrameCodec flags + trailing TLV fields + 37B FieldReport + 13B FieldHops + v1 rejection
    let mut fields = Vec::new();
    let ack = AckPayload {
        path: 2,
        ctr: 0x0200_0000_0000_0042,
        packets: 100,
        bytes: 120_000,
        recv_at_micros: 987_654_321,
        hold_micros: 1500,
    };
    let ack_raw = FrameCodec::encode_ack(ack);
    assert_eq!(ack_raw.len(), FrameCodec::ACK_LEN);
    FrameCodec::append_field(&mut fields, FIELD_REPORT, &ack_raw).unwrap();
    let hop = HopStatus {
        hop: 1,
        min_rtt_ms: 25,
        loss_q16: 655,
        btl_bw_kbps: 50_000,
        win_lo: 200,
        win_hi: 400,
    };
    let hop_raw = FrameCodec::encode_hop(hop);
    assert_eq!(hop_raw.len(), FrameCodec::HOP_LEN);
    FrameCodec::append_field(&mut fields, FIELD_HOPS, &hop_raw).unwrap();

    let mut base = FrameCodec::build_keepalive_want(0);
    assert_eq!(base[0], FrameType::Keepalive as u8 | FLAG_WANT);
    base = FrameCodec::join_fields(base, &fields).unwrap();
    assert_ne!(base[0] & FLAG_FIELDS, 0);
    let (bare, body, f_slice, want) = FrameCodec::split_fields(&base).unwrap();
    assert_eq!(bare, FrameType::Keepalive as u8);
    assert!(want);
    assert_eq!(FrameCodec::parse_body(bare, body).unwrap().frame_type, FrameType::Keepalive);
    let (t1, v1, rest1) = FrameCodec::next_field(f_slice).unwrap().unwrap();
    assert_eq!(t1, FIELD_REPORT);
    assert_eq!(FrameCodec::parse_ack(v1).unwrap(), ack);
    let (t2, v2, rest2) = FrameCodec::next_field(rest1).unwrap().unwrap();
    assert_eq!(t2, FIELD_HOPS);
    assert_eq!(FrameCodec::parse_hops(v2).unwrap(), vec![hop]);
    assert!(rest2.is_empty());

    // All removed v1 frame types must be rejected cleanly.
    for old_type in [0x06u8, 0x09, 0x0A, 0x0B, 0x0C, 0x10] {
        assert!(matches!(
            FrameCodec::parse(&[old_type, 0, 0, 0, 0, 0, 0]),
            Err(FrameError::UnknownType(_))
        ));
    }

    // 5. ReplayWindow & fixed 256-slot ReorderBuffer (exact one-shot deadline) & Refuser6
    let mut rw = ReplayWindow::new();
    assert_eq!(rw.admit(0), ReplayVerdict::Accepted);
    assert_eq!(rw.admit(0), ReplayVerdict::Duplicate);
    assert_eq!(rw.admit(9000), ReplayVerdict::Accepted);
    assert_eq!(rw.admit(872), ReplayVerdict::TooOld);
    assert_eq!(rw.admit(873), ReplayVerdict::Accepted);

    let mut rb = ReorderBuffer::new(0, 16, Duration::from_millis(40));
    rb.accept_late(Duration::from_secs(1));
    let t0 = Instant::now();
    assert!(rb.deadline().is_none());
    assert_eq!(rb.push(0, vec![0], t0), vec![vec![0]]);
    assert!(rb.deadline().is_none());
    assert!(rb.push(2, vec![2], t0).is_empty());
    assert!(rb.deadline().is_some());
    assert_eq!(rb.push(1, vec![1], t0), vec![vec![1], vec![2]]);
    assert!(rb.deadline().is_none());
    assert!(rb.push(4, vec![4], t0).is_empty());
    assert_eq!(rb.release(t0 + Duration::from_millis(45)), vec![vec![4]]);
    assert!(rb.deadline().is_none());
    assert_eq!(rb.push(3, vec![3], t0 + Duration::from_millis(100)), vec![vec![3]]);

    // Refuser6 smoke check (TCPv6 SYN -> RST|ACK).
    let mut r6 = Refuser6::new();
    let mut syn6 = vec![0u8; 60];
    syn6[0] = 0x60;
    syn6[4..6].copy_from_slice(&20u16.to_be_bytes());
    syn6[6] = 6;
    syn6[7] = 64;
    syn6[8..24].copy_from_slice(&std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    syn6[24..40].copy_from_slice(&std::net::Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1).octets());
    syn6[52] = 5 << 4;
    syn6[53] = 0x02;
    let rst6 = r6.refuse(&syn6, t0).expect("Refuser6 TCP RST");
    assert_eq!(rst6[53], 0x14);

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
    // 1. Wire v2 StreamWireCodec roundtrip for shrunk 3-uvarint fTally (no fSeen) + numbered body
    let tally = Tally {
        largest: 16_385,
        settled: 16_380,
        next: 16_300,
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

    let (pn, below, frames) = StreamWireCodec::parse_packet(&pkt).expect("parse v2 stream packet");
    assert_eq!(pn, 16_385);
    assert_eq!(below, 128);
    assert_eq!(frames.len(), 10);
    assert_eq!(frames[0].tally.as_ref(), Some(&tally));
    assert_eq!(frames[1].frame_type, StreamFrameType::Windows);
    assert_eq!(frames[2].addr, "example.com:443");
    assert_eq!(frames[3].data, b"hello");
    assert!(frames[3].fin);
    assert_eq!(frames[7].data, b"quic-dgram");
    assert_eq!(frames[9].frame_type, StreamFrameType::Member);

    // 2. Slim Arrivals OOO lateness & exact binomial (5e-4) LossShare regime-shift reset
    let t0 = Instant::now();
    let mut arr = Arrivals::new();
    arr.add(1, t0, true);
    arr.add(3, t0 + Duration::from_millis(5), true);
    assert!(arr.settle(t0 + Duration::from_millis(5))); // pn=2 missing -> settled=4
    assert_eq!(arr.settled, 4);
    assert_eq!(arr.gone, 1);
    // Late arrival of pn=2 20ms after pn=3 records 20ms lateness (v310.29 slim arrivals keeps gone=1)
    arr.add(2, t0 + Duration::from_millis(25), true);
    assert_eq!(arr.gone, 1);
    assert_eq!(arr.lateness(), Duration::from_millis(20));
    arr.add(5, t0 + Duration::from_millis(30), true);
    assert!(!arr.settle(t0 + Duration::from_millis(40))); // within 20ms wait, pn=4 not yet lost
    assert!(arr.settle(t0 + Duration::from_millis(55))); // past 20ms wait, pn=4 settled as missing

    let mut ls = LossShare::default();
    ls.fates(512, 384); // 75% burst loss
    assert!(ls.share > 0.70);
    ls.fates(128, 6); // sudden drop to ~4.7% loss -> exact binomial reset within 64..128 packets!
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

    // 4. Unified PathEstimator: Startup -> Drain -> ProbeBW + receiver-clock delivery rate
    let est = PathEstimator::new_at(t0);
    est.sizes(1200);
    let mut delivered = 0u64;
    let mut ctr = 1u64;
    for r in 0..8u64 {
        let send_t = t0 + Duration::from_millis(r * 40);
        est.on_send(ctr, 1200, send_t, false);
        let c_end = ctr + 1;
        est.on_send(c_end, 1200, send_t + Duration::from_millis(20), false);
        delivered += 200_000;
        est.on_ack(
            AckReport {
                ctr: c_end,
                number: c_end,
                packets: c_end,
                bytes: delivered,
                recv_at_micros: (r * 40 + 40) * 1000,
                hold_micros: 0,
            },
            send_t + Duration::from_millis(60),
        );
        ctr += 2;
    }
    let view = est.view();
    assert!(view.bandwidth > 1_000_000.0);
    assert_eq!(view.min_rtt, Duration::from_millis(40));

    // 5. Synthetic Wire v2 2-half stripe rebuild on StreamConn receiver
    let sent_from_conn = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let sent_cap = Arc::clone(&sent_from_conn);
    let mut sc_cfg = StreamConfig::new(
        Arc::new(move |p: &[u8], _filler: bool| {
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
    #[serde(default)]
    obfs_tls_port: u16,
    #[serde(default)]
    no_cap312_port: u16,
    lossy_port: u16,
    #[serde(default)]
    lossy14_bidir_port: u16,
    #[serde(default)]
    lossy30_port: u16,
    #[serde(default)]
    no_stream_port: u16,
    #[serde(default)]
    v1_reject_port: u16,
    #[serde(default)]
    no_pq_port: u16,
    #[serde(default)]
    look_quic_port: u16,
    #[serde(default)]
    look_quic_lossy_port: u16,
    #[serde(default)]
    look_quic_v1_reject_port: u16,
    #[serde(default)]
    look_tls_port: u16,
    tls_port: u16,
    sni: String,
    #[serde(default)]
    tcp_echo_addr: String,
    #[serde(default)]
    tcp_bulk_addr: String,
    #[serde(default)]
    tcp_sink_addr: String,
    #[serde(default)]
    protocol_version: u8,
    #[serde(default)]
    min_protocol_version: u8,
    #[serde(default)]
    version: String,
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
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
    assert_eq!(ports.protocol_version, 2, "expected Go interopserver Wire v2");
    assert_eq!(ports.min_protocol_version, 2, "expected Go interopserver MinVersion=2");
    println!(
        "[INFO] Connected to Go interopserver {} (Wire v{}..=v{})",
        ports.version, ports.min_protocol_version, ports.protocol_version
    );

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
        look: String::new(),
        look_name: String::new(),
        enable_pq: true,
        fake_tcp_port: 0,
        also: String::new(),
        allow_http3: false,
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
        let pq_ok = engine.pq_secured();
        engine.stop();
        assert_eq!(got.len(), 80);
        for (k, v) in &sent {
            assert_eq!(got.get(k), Some(v));
        }
        assert_eq!(snap.version, "3.3.0-rust");
        assert_eq!(snap.transport, "udp+bbr");
        assert!(streams_ok, "Wire v2 CAP_STREAM (1<<3) must be negotiated against Go v310.29");
        assert!(pq_ok && snap.pq_secured, "CapPQ (1<<7) ML-KEM-768 upgrade must complete on UDP");
        assert_eq!(snap.paths.len(), 4);
    }

    // A2. Wire v1 Rejection (`v1_reject_port`): must surface UnsupportedVersion(1..=1) immediately without fallback
    if ports.v1_reject_port != 0 {
        let engine = TsubasaEngine::new(handle.clone());
        let mut cfg = make_cfg("Go-V1-Reject", ports.v1_reject_port, 1);
        cfg.transport = "auto".into();
        let t0 = Instant::now();
        let err = engine
            .start(cfg, Arc::new(|_| {}))
            .await
            .expect_err("Wire v2 client must reject v1-only server");
        let elapsed = t0.elapsed();
        assert!(
            matches!(
                err,
                TsubasaEngineError::UnsupportedVersion {
                    peer_min: 1,
                    peer_max: 1
                }
            ),
            "expected UnsupportedVersion(1..=1), got: {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "v1 refusal should fail fast without timeout/fallback (took {elapsed:?})"
        );
        println!(
            "[PASS] Wire v1 server cleanly rejected in {}ms with: {err}",
            elapsed.as_millis()
        );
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

    // C. TCP/TLS StreamServer Fallback + >12s Silence Survival (Wire v2 streamPulse FlagWant -> FieldReport)
    {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let notify1 = Arc::new(tokio::sync::Notify::new());
        let notify2 = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n1_cb = Arc::clone(&notify1);
        let n2_cb = Arc::clone(&notify2);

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
                        n1_cb.notify_one();
                    }
                    if m.len() >= 80 {
                        n2_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("TCP/TLS start");

        for i in 0..40u32 {
            engine.push_packets(&[make_fake_ipv4(i, 300)]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify1.notified()).await;
        assert_eq!(received.lock().len(), 40);

        // Hold stream completely silent for 13 seconds (>2x 5s streamBeat) so Go StreamServer
        // sends FlagWant probes and Rust async streamPulse answers with FieldReport (zero disconnect!).
        tokio::time::sleep(Duration::from_secs(13)).await;
        let mid_snap = engine.telemetry_snapshot();
        assert!(mid_snap.running, "TCP/TLS stream must survive >12s silence");

        for i in 40..80u32 {
            engine.push_packets(&[make_fake_ipv4(i, 300)]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify2.notified()).await;
        let got = received.lock().clone();
        let snap = engine.telemetry_snapshot();
        let pq_ok = engine.pq_secured();
        let logs = engine.logs_snapshot().logs;
        engine.stop();
        assert_eq!(got.len(), 80, "all 40 post-silence TCP/TLS packets must echo intact");
        assert_eq!(snap.transport, "tcp/tls");
        assert!(pq_ok && snap.pq_secured, "CapPQ lossless upgrade must complete on TCP/TLS");
        assert!(
            !logs.iter().any(|l| l.contains("TCP/TLS disconnected")),
            "TCP/TLS stream unexpectedly disconnected during 13s silence: {logs:?}"
        );
        println!("[PASS] TCP/TLS StreamServer Wire v2 async streamPulse + CapPQ survived 13s silence + 80/80 echo");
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
            // E-1b: Full-duplex simultaneous 2 MiB download (`tcp_bulk_addr`) + 1 MiB upload (`tcp_sink_addr`)
            if !ports.tcp_sink_addr.is_empty() {
                let down_len = 2 * 1024 * 1024usize;
                let up_len = 1024 * 1024usize;
                let up_buf: Vec<u8> = (0..up_len)
                    .map(|i| ((i.wrapping_mul(53).wrapping_add(11)) & 0xFF) as u8)
                    .collect();
                let want_fnv = fnv1a_32(&up_buf);

                let dl_s = engine.open_stream(&ports.tcp_bulk_addr).expect("open fdx down");
                let ul_s = engine.open_stream(&ports.tcp_sink_addr).expect("open fdx up");

                let t0 = Instant::now();
                let dl_task = tokio::spawn(async move {
                    dl_s.write(&(down_len as u32).to_be_bytes()).await.unwrap();
                    let mut got = Vec::with_capacity(down_len);
                    while got.len() < down_len {
                        let c = dl_s.read(65536, Some(Duration::from_secs(15))).await.unwrap();
                        if c.is_empty() {
                            break;
                        }
                        got.extend_from_slice(&c);
                    }
                    dl_s.close();
                    got
                });
                let ul_task = tokio::spawn(async move {
                    ul_s.write(&up_buf).await.unwrap();
                    ul_s.close_write();
                    let mut hdr = Vec::with_capacity(12);
                    while hdr.len() < 12 {
                        let c = ul_s.read(64, Some(Duration::from_secs(15))).await.unwrap();
                        if c.is_empty() {
                            break;
                        }
                        hdr.extend_from_slice(&c);
                    }
                    ul_s.close();
                    hdr
                });

                let (dl_bytes, ul_hdr) = tokio::join!(dl_task, ul_task);
                let dl_bytes = dl_bytes.unwrap();
                let ul_hdr = ul_hdr.unwrap();
                let elapsed_ms = t0.elapsed().as_millis().max(1);
                assert_eq!(dl_bytes.len(), down_len, "full-duplex download truncated");
                for (i, &b) in dl_bytes.iter().enumerate() {
                    let want = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
                    assert_eq!(b, want, "full-duplex download mismatch at {i}");
                }
                assert_eq!(ul_hdr.len(), 12, "tcp_sink_addr must return 12B [count:u64][fnv32a:u32]");
                let got_cnt = u64::from_be_bytes(ul_hdr[0..8].try_into().unwrap());
                let got_fnv = u32::from_be_bytes(ul_hdr[8..12].try_into().unwrap());
                assert_eq!(got_cnt, up_len as u64);
                assert_eq!(got_fnv, want_fnv);
                println!(
                    "[PASS] Full-duplex Wire v2 Streams (2 MiB down + 1 MiB up via tcp_sink_addr): {elapsed_ms}ms (fnv32a={got_fnv:#010x})"
                );
            }

            // E-1c: 4 paused downloads must NOT block a 5th active stream (Wire v2 paused-stream fix!)
            {
                let mut paused = Vec::new();
                for _ in 0..4 {
                    let ps = engine
                        .open_stream(&ports.tcp_bulk_addr)
                        .expect("open paused download");
                    // Request 16 MiB each and intentionally DO NOT read them!
                    ps.write(&(16 * 1024 * 1024u32).to_be_bytes()).await.unwrap();
                    paused.push(ps);
                }
                // Let paused streams saturate their per-stream windows.
                tokio::time::sleep(Duration::from_millis(300)).await;

                let active_len = 1024 * 1024usize;
                let active_s = engine
                    .open_stream(&ports.tcp_bulk_addr)
                    .expect("open 5th active stream");
                let t0 = Instant::now();
                active_s
                    .write(&(active_len as u32).to_be_bytes())
                    .await
                    .unwrap();
                let mut acc = Vec::with_capacity(active_len);
                while acc.len() < active_len {
                    let c = active_s
                        .read(65536, Some(Duration::from_secs(10)))
                        .await
                        .expect("5th active stream must not stall behind 4 paused downloads");
                    if c.is_empty() {
                        break;
                    }
                    acc.extend_from_slice(&c);
                }
                let elapsed_ms = t0.elapsed().as_millis().max(1);
                active_s.close();
                for ps in paused {
                    ps.close();
                }
                assert_eq!(acc.len(), active_len);
                for (i, &b) in acc.iter().enumerate() {
                    let want = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
                    assert_eq!(b, want, "5th active stream byte mismatch at {i}");
                }
                println!(
                    "[PASS] 4 paused 16 MiB downloads did NOT block 5th active 1 MiB stream ({elapsed_ms}ms)"
                );
            }

            engine.stop();
            println!("[PASS] Rust Wire v2 single per-session StreamConn on steady path (1 lone + 4 concurrent + fdx + 4 paused)");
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
                "[PASS] Rust Wire v2 Stripe-Streams 256 KiB bidir + 2 MiB bulk over 14% bidir loss: {}ms ({:.1} Mbps, rebuilt={}, repairs_sent={}, lost={})",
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
                "[PASS] Rust Wire v2 Stripe-Streams 128 KiB bidir + 1 MiB bulk over 30% bidir loss: {}ms (rebuilt={}, repairs_sent={}, lost={})",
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
                    "[PASS] Rust LocalTCPBridge -> Wire v2 TsubasaStream -> Go 310.29-yamabiko ({} B)",
                    got_payload.len()
                );
            }
        }
    }

    // G. Live Full-Stack 8-Second Strict 0 Hz Idle Redline (`tx = 0, rx = 0` over 8.0s!)
    // Uses `paths = 1` against pure upstream Go `310.34-yamabiko` (whose multipath `probeIdle` is 5s)
    // to verify StreamConn + keepalive + FEC-adapt emit zero idle packets for 8 full seconds.
    // Note: Bind a deterministic `read_to_end -> write_all -> drained_rx -> shutdown` echo listener
    // (same pattern as E-2 / E-3) rather than `ports.tcp_echo_addr` (`io.Copy(conn, conn)`), because
    // Darwin XNU's `lo0`-routed non-loopback host IP exhibits a kernel TCP half-close race where a
    // concurrent 2-chunk echo + immediate `CloseWrite()` can deliver premature EOF after chunk 1.
    if !ports.tcp_echo_addr.is_empty() {
        let target: SocketAddr = format!("127.0.0.1:{}", ports.udp_port).parse().unwrap();
        let (tap_port, tx_pkts, rx_pkts, tap_stop) = spawn_udp_counter_tap(target).await;

        let echo_ip = ports.tcp_echo_addr.split(':').next().unwrap();
        let idle_echo_ln = tokio::net::TcpListener::bind(format!("{echo_ip}:0"))
            .await
            .expect("bind idle-check echo listener");
        let idle_echo_addr = idle_echo_ln.local_addr().unwrap().to_string();
        let data = vec![0x42u8; 2048];
        let expected_idle = data.clone();
        let (drained_tx, drained_rx) = tokio::sync::oneshot::channel::<()>();
        let idle_echo_srv = tokio::spawn(async move {
            let (mut sock, _) = idle_echo_ln.accept().await.expect("accept idle-check echo");
            let mut uploaded = Vec::with_capacity(expected_idle.len());
            tokio::io::AsyncReadExt::read_to_end(&mut sock, &mut uploaded)
                .await
                .expect("read uploaded idle-check bytes");
            assert_eq!(uploaded, expected_idle);
            tokio::io::AsyncWriteExt::write_all(&mut sock, &uploaded)
                .await
                .expect("write echoed idle-check bytes");
            let _ = drained_rx.await;
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut sock).await;
        });

        let engine = TsubasaEngine::new(handle.clone());
        engine
            .start(
                make_cfg("Go-8s-ZeroHz-Idle", tap_port, 1),
                Arc::new(|_| {}),
            )
            .await
            .expect("ZeroHz tap start");

        let s = engine
            .open_stream(&idle_echo_addr)
            .expect("open idle-check stream");
        s.write(&data).await.unwrap();
        s.close_write();
        let mut echoed = Vec::with_capacity(data.len());
        while echoed.len() < data.len() {
            let chunk = s.read(32768, Some(Duration::from_secs(5))).await.unwrap();
            if chunk.is_empty() {
                break;
            }
            echoed.extend_from_slice(&chunk);
        }
        let _ = drained_tx.send(());
        let eof_chunk = s.read(4096, Some(Duration::from_secs(5))).await.unwrap();
        assert!(eof_chunk.is_empty());
        idle_echo_srv.await.unwrap();
        assert_eq!(echoed, data);
        s.close();

        // Allow 1.0s markDelay watermark ping + 2.0s multipath busy tail + 0.5s final reports/calib to settle.
        tokio::time::sleep(Duration::from_millis(3800)).await;

        assert!(
            engine.is_timers_disarmed(),
            "2-gear idle disarm must be active (timers_disarmed == true) after settle"
        );
        let turns_before = engine.idle_timer_turns();
        tx_pkts.store(0, Ordering::SeqCst);
        rx_pkts.store(0, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(8)).await;
        let idle_tx = tx_pkts.load(Ordering::SeqCst);
        let idle_rx = rx_pkts.load(Ordering::SeqCst);
        let turns_delta = engine.idle_timer_turns().saturating_sub(turns_before);
        let still_disarmed = engine.is_timers_disarmed();

        engine.stop();
        tap_stop.notify_waiters();

        assert_eq!(
            (idle_tx, idle_rx, turns_delta, still_disarmed),
            (0, 0, 0, true),
            "8-second strict 0 Hz idle redline violated! Expected (tx=0, rx=0, timer_turns=0, disarmed=true), got (tx={idle_tx}, rx={idle_rx}, timer_turns={turns_delta}, disarmed={still_disarmed})"
        );
        println!("[PASS] Live Full-Stack 8-Second Strict 0 Hz Idle Verified: tx=0, rx=0, timer_turns=0, disarmed=true!");
    }

    Box::pin(run_v320_live_interop(&handle, &ports, &psk_hex)).await;

    let _ = child.kill();
    let _ = child.wait();
}

async fn run_v320_live_interop(
    handle: &tokio::runtime::Handle,
    ports: &InteropPorts,
    psk_hex: &str,
) {
    let make_cfg = |name: &str, port: u16, paths: usize| TunnelConfig {
        name: name.into(),
        server: format!("127.0.0.1:{port}"),
        psk_hex: psk_hex.to_string(),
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
        look: String::new(),
        look_name: String::new(),
        enable_pq: true,
        fake_tcp_port: 0,
        also: String::new(),
        allow_http3: false,
    };

    // H. Graceful CapPQ Fallback (`no_pq_port`: server disables PQ, client keeps enable_pq=true)
    if ports.no_pq_port != 0 {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        engine
            .start(
                make_cfg("Go-NoPQ-Fallback", ports.no_pq_port, 2),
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
            .expect("no_pq_port UDP start");

        assert!(
            !engine.pq_secured(),
            "pq_secured must be false when peer does not announce CAP_PQ"
        );
        for i in 0..40u32 {
            engine.push_packets(&[make_fake_ipv4(i, 180)]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        let got_len = received.lock().len();
        engine.stop();
        assert_eq!(got_len, 40, "no_pq_port fallback must echo all 40 packets");
        println!("[PASS] Graceful non-PQ fallback on no_pq_port (40/40 echo, pq_secured=false)");
    }

    // I. Chrome 158 `-look quic` 1-RTT Hybrid PQ + Multi-Path PathJoin + Streams (`look_quic_port`)
    if ports.look_quic_port != 0 {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        let mut cfg = make_cfg("Go-Look-QUIC-4Path", ports.look_quic_port, 4);
        cfg.obfs_enabled = false;
        cfg.look = "quic".into();
        cfg.look_name = "www.cloudflare.com".into();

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
                    if m.len() >= 64 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("look_quic_port start");

        assert!(engine.pq_secured(), "-look quic 1-RTT hybrid must be PQ-secured");
        let mut sent = HashMap::new();
        for i in 0..64u32 {
            let p = make_fake_ipv4(i, 220);
            sent.insert(i, p.clone());
            engine.push_packets(&[p]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        let got = received.lock().clone();
        assert_eq!(got.len(), 64, "look_quic_port must echo all 64 packets");
        for (k, v) in &sent {
            assert_eq!(got.get(k), Some(v));
        }

        // Also verify BBR StreamConn bulk transfer over `-look quic` 4-path!
        if !ports.tcp_bulk_addr.is_empty() && engine.streams_available() {
            let bulk_len = 256 * 1024usize;
            let s = engine
                .open_stream(&ports.tcp_bulk_addr)
                .expect("open bulk stream over -look quic");
            s.write(&(bulk_len as u32).to_be_bytes()).await.unwrap();
            let mut acc = Vec::with_capacity(bulk_len);
            while acc.len() < bulk_len {
                let c = s
                    .read(65536, Some(Duration::from_secs(10)))
                    .await
                    .expect("read bulk over -look quic");
                if c.is_empty() {
                    break;
                }
                acc.extend_from_slice(&c);
            }
            s.close();
            assert_eq!(acc.len(), bulk_len);
            for (i, &b) in acc.iter().enumerate() {
                let want = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
                assert_eq!(b, want, "-look quic bulk byte mismatch at {i}");
            }
        }
        let snap = engine.telemetry_snapshot();
        engine.stop();
        assert_eq!(snap.paths.len(), 4, "expected 4 PathJoin paths under -look quic");
        println!("[PASS] Chrome 158 -look quic 1-RTT Hybrid PQ + 4-path PathJoin + 64/64 echo + 256 KiB bulk");
    }

    // J. Chrome 158 `-look quic` Under 25% Bidirectional Loss INCLUDING Initial Flight (`look_quic_lossy_port`)
    if ports.look_quic_lossy_port != 0 {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashSet::<u32>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        let mut cfg = make_cfg("Go-Look-QUIC-Lossy25", ports.look_quic_lossy_port, 2);
        cfg.obfs_enabled = false;
        cfg.look = "quic".into();
        cfg.look_name = "www.cloudflare.com".into();
        cfg.fec_min = 3;
        cfg.fec_max = 6;

        engine
            .start(
                cfg,
                Arc::new(move |pkts| {
                    let mut s = rec_cb.lock();
                    for p in pkts {
                        if let Some(seq) = extract_seq(&p) {
                            s.insert(seq);
                        }
                    }
                    if s.len() >= 48 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("look_quic_lossy_port handshake must survive 25% Initial flight loss via Resend()");

        assert!(engine.pq_secured());
        for i in 0..48u32 {
            engine.push_packets(&[make_fake_ipv4(i, 180)]);
            if i % 8 == 7 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), notify.notified()).await;
        let got_len = received.lock().len();
        engine.stop();
        assert_eq!(
            got_len, 48,
            "expected 48/48 recovered over 25% lossy -look quic"
        );
        println!("[PASS] Chrome 158 -look quic survived 25% bidir loss (incl. Initial flight Resend) + 48/48 echo");
    }

    // K. Chrome 158 `-look quic` Wire v1 Rejection (`look_quic_v1_reject_port`)
    if ports.look_quic_v1_reject_port != 0 {
        let engine = TsubasaEngine::new(handle.clone());
        let mut cfg = make_cfg("Go-Look-QUIC-V1-Reject", ports.look_quic_v1_reject_port, 1);
        cfg.transport = "auto".into();
        cfg.obfs_enabled = false;
        cfg.look = "quic".into();
        cfg.look_name = "www.cloudflare.com".into();
        let t0 = Instant::now();
        let err = engine
            .start(cfg, Arc::new(|_| {}))
            .await
            .expect_err("-look quic client must reject v1-only mimic server");
        let elapsed = t0.elapsed();
        assert!(
            matches!(
                err,
                TsubasaEngineError::UnsupportedVersion {
                    peer_min: 1,
                    peer_max: 1
                }
            ),
            "expected UnsupportedVersion(1..=1) on look_quic_v1_reject_port, got: {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "look_quic v1 refusal should fail fast without fallback (took {elapsed:?})"
        );
        println!(
            "[PASS] Chrome 158 -look quic v1 server rejected in {}ms with: {err}",
            elapsed.as_millis()
        );
    }

    // L. Chrome 158 `-look tls` Raw TCP TLS 1.3 Mimicry + AES-256-CTR Record Stream (`look_tls_port`)
    if ports.look_tls_port != 0 {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        let mut cfg = make_cfg("Go-Look-TLS", ports.look_tls_port, 1);
        cfg.transport = "tcp".into();
        cfg.obfs_enabled = false;
        cfg.obfs_prefix = "none".into();
        cfg.look = "tls".into();
        cfg.look_name = "www.cloudflare.com".into();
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
                    if m.len() >= 64 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("look_tls_port raw TCP Chrome 158 mimicry start");

        assert!(engine.pq_secured(), "-look tls 1-RTT hybrid must be PQ-secured");
        let mut sent = HashMap::new();
        for i in 0..64u32 {
            let p = make_fake_ipv4(i, 320);
            sent.insert(i, p.clone());
            engine.push_packets(&[p]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        let got = received.lock().clone();
        let snap = engine.telemetry_snapshot();
        engine.stop();
        assert_eq!(got.len(), 64, "look_tls_port must echo all 64 packets");
        for (k, v) in &sent {
            assert_eq!(got.get(k), Some(v));
        }
        assert_eq!(snap.transport, "tcp/tls");
        assert!(snap.pq_secured);
        println!("[PASS] Chrome 158 -look tls raw TCP mimicry + AES-256-CTR record stream (64/64 echo, pq_secured=true)");
    }

    // M. v312.25 Cap312 + obfs=none (0B obfs.Short + 8B ShortHeader + short frames + Stream v312)
    {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        let mut cfg = make_cfg("Go-Cap312-Plain", ports.udp_port, 2);
        cfg.obfs_enabled = true;
        cfg.obfs_prefix = "none".into();
        cfg.fec_min = 0;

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
                    if m.len() >= 64 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("v312.25 Cap312 obfs=none start");

        assert!(engine.pq_secured(), "Cap312 obfs=none must complete CapPQ upgrade");
        let mut sent = HashMap::new();
        for i in 0..64u32 {
            let p = make_fake_ipv4(i, 300);
            sent.insert(i, p.clone());
            engine.push_packets(&[p]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        let got = received.lock().clone();
        assert_eq!(got.len(), 64, "Cap312 obfs=none must echo all 64 packets");
        for (k, v) in &sent {
            assert_eq!(got.get(k), Some(v));
        }

        if !ports.tcp_bulk_addr.is_empty() && engine.streams_available() {
            let bulk_len = 512 * 1024usize;
            let s = engine
                .open_stream(&ports.tcp_bulk_addr)
                .expect("open stream over Cap312 obfs=none");
            s.write(&(bulk_len as u32).to_be_bytes()).await.unwrap();
            let mut acc = Vec::with_capacity(bulk_len);
            while acc.len() < bulk_len {
                let c = s
                    .read(65536, Some(Duration::from_secs(10)))
                    .await
                    .expect("read bulk over Cap312 obfs=none");
                if c.is_empty() {
                    break;
                }
                acc.extend_from_slice(&c);
            }
            s.close();
            assert_eq!(acc.len(), bulk_len);
            for (i, &b) in acc.iter().enumerate() {
                let want = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
                assert_eq!(b, want, "Cap312 obfs=none bulk mismatch at {i}");
            }
        }
        let logs = engine.logs_snapshot().logs.join("\n");
        assert!(
            logs.contains("cap312=on"),
            "expected Cap312 negotiated on obfs=none; logs:\n{logs}"
        );
        engine.stop();
        println!("[PASS] v312.25 Cap312 + obfs=none (0B obfs.Short + 8B ShortHeader + Stream v312): 64/64 echo + 512 KiB bulk");
    }

    // N. v312.25 Cap312 + obfs=tls (5B TLS obfs.Short + 8B ShortHeader + Stream v312)
    if ports.obfs_tls_port != 0 {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        let mut cfg = make_cfg("Go-Cap312-ObfsTLS", ports.obfs_tls_port, 2);
        cfg.obfs_enabled = true;
        cfg.obfs_prefix = "tls".into();
        cfg.fec_min = 0;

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
                    if m.len() >= 64 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("v312.25 Cap312 obfs=tls start");

        assert!(engine.pq_secured());
        let mut sent = HashMap::new();
        for i in 0..64u32 {
            let p = make_fake_ipv4(i, 280);
            sent.insert(i, p.clone());
            engine.push_packets(&[p]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        let got = received.lock().clone();
        assert_eq!(got.len(), 64, "Cap312 obfs=tls must echo all 64 packets");
        for (k, v) in &sent {
            assert_eq!(got.get(k), Some(v));
        }

        if !ports.tcp_bulk_addr.is_empty() && engine.streams_available() {
            let bulk_len = 256 * 1024usize;
            let s = engine
                .open_stream(&ports.tcp_bulk_addr)
                .expect("open stream over Cap312 obfs=tls");
            s.write(&(bulk_len as u32).to_be_bytes()).await.unwrap();
            let mut acc = Vec::with_capacity(bulk_len);
            while acc.len() < bulk_len {
                let c = s
                    .read(65536, Some(Duration::from_secs(10)))
                    .await
                    .expect("read bulk over Cap312 obfs=tls");
                if c.is_empty() {
                    break;
                }
                acc.extend_from_slice(&c);
            }
            s.close();
            assert_eq!(acc.len(), bulk_len);
        }
        let logs = engine.logs_snapshot().logs.join("\n");
        assert!(
            logs.contains("cap312=on"),
            "expected Cap312 negotiated on obfs=tls; logs:\n{logs}"
        );
        engine.stop();
        println!("[PASS] v312.25 Cap312 + obfs=tls (5B TLS obfs.Short + 8B ShortHeader + Stream v312): 64/64 echo + 256 KiB bulk");
    }

    // O. Graceful v310 long-header/long-frame fallback when server withholds Cap312 (`no_cap312_port`)
    if ports.no_cap312_port != 0 {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        let mut cfg = make_cfg("Go-NoCap312", ports.no_cap312_port, 1);
        cfg.obfs_enabled = true;
        cfg.obfs_prefix = "none".into();
        cfg.fec_min = 0;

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
                    if m.len() >= 48 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("no_cap312_port v310 fallback start");

        let mut sent = HashMap::new();
        for i in 0..48u32 {
            let p = make_fake_ipv4(i, 240);
            sent.insert(i, p.clone());
            engine.push_packets(&[p]);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        let got = received.lock().clone();
        assert_eq!(got.len(), 48, "no_cap312_port must echo all 48 packets");
        for (k, v) in &sent {
            assert_eq!(got.get(k), Some(v));
        }
        let logs = engine.logs_snapshot().logs.join("\n");
        assert!(
            logs.contains("cap312=off"),
            "expected Cap312 disabled on no_cap312_port; logs:\n{logs}"
        );
        engine.stop();
        println!("[PASS] Graceful v310 fallback on no_cap312_port (cap312=off, 48/48 echo)");
    }

    // P. CapBack 0-RTT returning flow (`start_back` + `0xd0` early-data + `fieldHere` + per-flow CID)
    //    directly against live Go v312.25 `look_quic_port`!
    if ports.look_quic_port != 0 {
        use tsubasa_core::crypto::{CAP_310, CAP_312, CAP_BACK, CAP_DATAGRAM};
        let psk = decode_hex(&psk_hex).unwrap();
        let addr: SocketAddr = format!("127.0.0.1:{}", ports.look_quic_port)
            .parse()
            .unwrap();
        let caps = CAP_PQ | CAP_STREAM | CAP_DATAGRAM | CAP_310 | CAP_BACK | CAP_312;

        // 1. Open initial `-look quic` session negotiating CapBack + Cap312
        let sock1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock1.connect(addr).await.unwrap();
        let (mut hs1, flight1) =
            MimicClientHandshake::start(&psk, "www.cloudflare.com", caps, DEFAULT_SHAPE).unwrap();
        for d in &flight1 {
            sock1.send(d).await.unwrap();
        }
        let mut buf = vec![0u8; 4096];
        let sess = loop {
            let n = tokio::time::timeout(Duration::from_secs(3), sock1.recv(&mut buf))
                .await
                .expect("initial look_quic reply timeout")
                .unwrap();
            if let Some(s) = hs1.receive(&buf[..n]).unwrap() {
                break s;
            }
        };
        assert!(
            sess.has_capability(CAP_312) && sess.has_capability(CAP_BACK),
            "Go v312.25 look_quic_port must negotiate both Cap312 and CapBack"
        );
        let link = TsubasaLink::new(sess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
        let sh1 = MimicDataShaper::new(&psk, true).short();
        // Send one packet on flow 1 so server registers flow 1, then drop flow 1 socket!
        let p1 = make_fake_ipv4(100, 120);
        for w in link.encode(&p1).unwrap() {
            sock1.send(&sh1.wrap(&w)).await.unwrap();
        }
        let n1 = tokio::time::timeout(Duration::from_secs(3), sock1.recv(&mut buf))
            .await
            .expect("flow 1 echo timeout")
            .unwrap();
        let inner1 = sh1.unwrap(&buf[..n1]).unwrap();
        let evs1 = link.decode(&inner1).unwrap();
        assert!(evs1
            .iter()
            .any(|e| matches!(e, LinkEvent::Data { payload, .. } if payload == &p1)));
        drop(sock1); // Flow 1 retired!

        // 2. Open fresh UDP socket (new client port!) and resume via CapBack 0-RTT early-data!
        let sock2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock2.connect(addr).await.unwrap();
        let (mut hs2, flight2) = MimicClientHandshake::start_back(
            &psk,
            "www.cloudflare.com",
            caps,
            DEFAULT_SHAPE,
            link.id(),
            0,
        )
        .unwrap();
        let sh2 = hs2.shaper().short(); // per-flow CID + Cap312 8B short header!
        for d in &flight2 {
            sock2.send(d).await.unwrap();
        }
        // Immediately send 0-RTT `0xd0` early-data packet behind returning hello!
        let p2 = make_fake_ipv4(200, 120);
        let wires2 = link.encode(&p2).unwrap();
        assert_eq!(wires2.len(), 1);
        let early = hs2.early(&sh2, &wires2[0]);
        assert_eq!(early[0] & 0xF0, 0xD0, "early packet must carry QUIC 0-RTT 0xd0 header");
        sock2.send(&early).await.unwrap();

        // Receive BOTH the returning hello reply (fieldHere=1 -> !gone()) AND the echoed p2!
        let mut got_hello = false;
        let mut got_p2 = false;
        let deadline = Instant::now() + Duration::from_secs(4);
        while !(got_hello && got_p2) {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "CapBack 0-RTT timed out (got_hello={got_hello}, got_p2={got_p2})");
            let n = tokio::time::timeout(rem, sock2.recv(&mut buf))
                .await
                .expect("flow 2 recv timeout")
                .unwrap();
            if (buf[0] & 0x80) != 0 {
                if hs2.receive(&buf[..n]).unwrap().is_some() {
                    assert!(!hs2.gone(), "server must report fieldHere=1 (session still alive!)");
                    got_hello = true;
                }
            } else if let Ok(inner) = sh2.unwrap(&buf[..n]) {
                if let Ok(evs) = link.decode(&inner) {
                    if evs
                        .iter()
                        .any(|e| matches!(e, LinkEvent::Data { payload, .. } if payload == &p2))
                    {
                        got_p2 = true;
                    }
                }
            }
        }
        println!("[PASS] v312.25 CapBack 0-RTT resume on look_quic_port (start_back + 0xd0 early-data + fieldHere=1 + per-flow CID DataShaper.Short)");
    }
}

#[test]
fn v320_pq_mimic_faketcp_and_quickwins_unit_suite() {
    // 1. Go 1.27.4 FIPS 140-3 ML-KEM-768 CAST KAT verification
    let mut seed = [0u8; 64];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i + 1) as u8;
    }
    let dk = DecapsulationKey768::from_seed(&seed).expect("dk from CAST seed");
    let ek = dk.encapsulation_key();
    let mut m = [0u8; 32];
    for (i, b) in m.iter_mut().enumerate() {
        *b = (0x41 + i) as u8;
    }
    let (k_enc, ct) = ek.encapsulate_with_seed(&m);
    assert_eq!(
        encode_hex(&k_enc),
        "5501fc523b745f41762a188de44a59b920f430146204ee4e793732396df7aa48"
    );
    let k_dec = dk.decapsulate(&ct).expect("decapsulate");
    assert_eq!(k_dec, k_enc);
    let k_rej = dk.decapsulate(&[0u8; 1088]).expect("implicit reject");
    assert_eq!(
        encode_hex(&k_rej),
        "01a1033a2e6833807fd39180be3b4f0a1f6f505167569d0e5e5e1fdb52a910ec"
    );

    // 2. Dual-phase AEAD upgrade + double-upgrade rejection + TsubasaLink ErrNotReady / ErrFirstKeys + SayAddrs / SayInPlaceOf
    let psk = decode_hex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039").unwrap();
    let init = TsubasaInitiator::new(&psk, CAP_PQ | CAP_STREAM).unwrap();
    let resp = TsubasaResponder::new(&psk, CAP_PQ | CAP_STREAM).unwrap();
    let (resp_wire, srv_sess) = resp.accept(&init.make_hello().unwrap()).unwrap();
    let cli_sess = init.finish(&resp_wire).unwrap();

    let cli_link = TsubasaLink::new(
        cli_sess,
        DropWindow::default(),
        SizingParams::MAX_UDP_PAYLOAD,
        SizingPolicy::Auto,
    )
    .unwrap();
    let srv_link = TsubasaLink::new(
        srv_sess,
        DropWindow::default(),
        SizingParams::MAX_UDP_PAYLOAD,
        SizingPolicy::Auto,
    )
    .unwrap();
    assert!(cli_link.pq_pending());
    assert!(!cli_link.secured());
    assert!(matches!(cli_link.encode(b"too-early"), Err(FrameError::NotReady)));

    // Complete two-step CapPQ handshake across simulated packet loss!
    let mut c2s = cli_link.pq_initiate().unwrap();
    let mut dropped_once = false;
    for round in 0..8 {
        let mut s2c = Vec::new();
        for pkt in c2s.drain(..) {
            if !dropped_once && round == 0 && s2c.is_empty() {
                dropped_once = true;
                continue; // drop first packet to test FEC recovery + tick resend
            }
            for ev in srv_link.decode(&pkt).unwrap() {
                if let LinkEvent::Reply { datagrams } = ev {
                    s2c.extend(datagrams);
                }
            }
        }
        for pkt in s2c {
            for ev in cli_link.decode(&pkt).unwrap() {
                if let LinkEvent::Reply { datagrams } = ev {
                    c2s.extend(datagrams);
                }
            }
        }
        if cli_link.secured() && srv_link.secured() {
            break;
        }
        c2s.extend(cli_link.pq_tick());
        for pkt in srv_link.pq_tick() {
            for ev in cli_link.decode(&pkt).unwrap() {
                if let LinkEvent::Reply { datagrams } = ev {
                    c2s.extend(datagrams);
                }
            }
        }
    }
    assert!(cli_link.secured() && srv_link.secured());
    // Double upgrade must be rejected with NoUpgrade
    assert!(matches!(
        cli_link.session.upgrade(&[0u8; 32], b"dup"),
        Err(TsubasaCryptoError::NoUpgrade)
    ));
    // Phase-0 packet after upgrade must be rejected with FrameError::FirstKeys
    let stale_p0 = cli_link
        .session
        .seal_initial(&FrameCodec::build_keepalive(0));
    assert!(matches!(srv_link.decode(&stale_p0), Err(FrameError::FirstKeys)));

    // SayAddrs (FieldAddrs4/6) + SayInPlaceOf (FieldPlace) quick wins
    let old_init = TsubasaInitiator::new(&psk, CAP_STREAM).unwrap();
    let old_resp = TsubasaResponder::new(&psk, CAP_STREAM).unwrap();
    let (old_rw, _) = old_resp.accept(&old_init.make_hello().unwrap()).unwrap();
    let old_link = TsubasaLink::new(
        old_init.finish(&old_rw).unwrap(),
        DropWindow::default(),
        SizingParams::MAX_UDP_PAYLOAD,
        SizingPolicy::Auto,
    )
    .unwrap();
    let ip4 = std::net::IpAddr::V4(Ipv4Addr::new(10, 9, 0, 42));
    assert!(cli_link.say_addrs(&[(ip4, 24)]));
    assert!(cli_link.say_in_place_of(&old_link));
    let mut saw_addrs4 = false;
    let mut saw_addrs6 = false;
    let mut saw_place = false;
    for w in cli_link.encode(b"payload-with-fields").unwrap() {
        for ev in srv_link.decode(&w).unwrap() {
            match ev {
                LinkEvent::Addrs { addrs, six } => {
                    if !six {
                        assert_eq!(addrs, vec![(ip4, 24)]);
                        saw_addrs4 = true;
                    } else {
                        assert!(addrs.is_empty());
                        saw_addrs6 = true;
                    }
                }
                LinkEvent::Place { in_place_of } => {
                    assert!(!in_place_of.is_empty());
                    saw_place = true;
                }
                _ => {}
            }
        }
    }
    assert!(
        saw_addrs4 && saw_addrs6 && saw_place,
        "expected FieldAddrs4, empty FieldAddrs6, and FieldPlace"
    );

    // 3. Chrome 158 templates, 1-RTT HybridInitiator, MimicDataShaper, and MimicClientHandshake loopback
    let _qt = chrome_quic_template();
    let _tt = chrome_tls_template();

    let hyb = HybridInitiator::new(&psk, CAP_STREAM).unwrap();
    let hi = hyb.init(160).unwrap();
    let (hrep, hs_srv, _) = resp.accept_hybrid_path(&hi, 200).unwrap();
    let hs_srv = hs_srv.expect("hybrid server session");
    let hs_cli = hyb.finish(&hrep).unwrap();
    assert!(hs_cli.upgraded() && hs_srv.upgraded());

    let c_shaper = MimicDataShaper::new(&psk, true);
    let s_shaper = MimicDataShaper::new(&psk, false);
    assert_eq!(c_shaper.overhead(), 9);
    assert_eq!(s_shaper.overhead(), 1);
    let wire_p1 = hs_cli.seal(0, b"mimic-frame");
    let shaped = c_shaper.wrap(&wire_p1);
    assert_eq!(shaped.len(), wire_p1.len() + 9);
    assert_eq!(s_shaper.unwrap(&shaped).unwrap(), wire_p1);

    let msrv = MimicServer::new(&psk, CAP_STREAM, DEFAULT_SHAPE).unwrap();
    let (mut mcli, first_flight) =
        MimicClientHandshake::start(&psk, "www.cloudflare.com", CAP_STREAM, DEFAULT_SHAPE)
            .unwrap();
    let first_refs: Vec<&[u8]> = first_flight.iter().map(|v| v.as_slice()).collect();
    let (reply_flight, srv_opt, _) = msrv.answer(&first_refs, 16).unwrap();
    assert!(srv_opt.is_some());
    assert!(!reply_flight.is_empty());
    let mut done_sess = None;
    for pkt in reply_flight {
        if let Some(s) = mcli.receive(&pkt).unwrap() {
            done_sess = Some(s);
        }
    }
    assert!(done_sess.expect("MimicClientHandshake finish with hello_tail recovery").upgraded());

    // 4. Portable Fake-TCP core (wire, RFC 5961 RST resistance, SynGate, RecordShaper, AutoWire)
    let c_ep = FakeTcpEndpoint::new([10, 0, 0, 2], 50001, [198, 51, 100, 10], 443, 0x1000, false);
    let srv_ep = FakeTcpEndpoint::new([198, 51, 100, 10], 443, [10, 0, 0, 2], 50001, 0x2000, true);
    let syn = c_ep.open().expect("SYN");
    let (syn_acks, _) = srv_ep.on_packet(&syn);
    assert_eq!(syn_acks.len(), 1);
    let (acks, _) = c_ep.on_packet(&syn_acks[0]);
    assert_eq!(acks.len(), 1);
    let _ = srv_ep.on_packet(&acks[0]);
    assert!(c_ep.established() && srv_ep.established());
    let data_pkt = c_ep.seal(b"faketcp-hello").expect("seal data");
    let (_, delivered) = srv_ep.on_packet(&data_pkt);
    assert_eq!(delivered, vec![b"faketcp-hello".to_vec()]);
    // Out-of-exact-seq forged RST must be ignored (RFC 5961)
    let forged_rst = tsubasa_core::faketcp::build_packet(&tsubasa_core::faketcp::FakeTcpSegment {
        src_ip: [10, 0, 0, 2],
        dst_ip: [198, 51, 100, 10],
        src_addr: None,
        dst_addr: None,
        src_port: 50001,
        dst_port: 443,
        seq: 0x1001u32.wrapping_add(1234),
        ack: 0,
        flags: tsubasa_core::faketcp::FLAG_RST,
        payload: Vec::new(),
        options: Vec::new(),
        window: 65535,
        id: 1,
        label: 0,
        ttl: 64,
    })
    .expect("build forged RST");
    let _ = srv_ep.on_packet(&forged_rst);
    assert!(!srv_ep.is_closed(), "RFC 5961: in-window non-exact RST must not close");

    let gate = SynGate::new(&[psk.as_slice()]);
    let now_s = 1_750_000_000i64;
    let isn = tsubasa_core::faketcp::syn_isn(&psk, now_s, true);
    let from1: SocketAddr = "10.0.0.2:50001".parse().unwrap();
    let from2: SocketAddr = "10.0.0.3:50002".parse().unwrap();
    assert!(gate.admit(isn, from1, now_s));
    assert!(
        !gate.admit(isn, from2, now_s),
        "cross-IP token replay must be rejected"
    );

    let rec = RecordShaper::new(&psk);
    assert_eq!(rec.overhead(), 5);
    let wrapped_rec = rec.wrap(&wire_p1);
    assert_eq!(wrapped_rec.len(), wire_p1.len() + 5);
    assert_eq!(rec.unwrap(&wrapped_rec).unwrap(), wire_p1);

    let mut aw = AutoWire::new();
    assert_eq!(aw.phase(), AutoPhase::Steady);
    let _ = aw.step(AutoIn {
        silent: true,
        ..Default::default()
    });
    assert_eq!(aw.phase(), AutoPhase::Probing);
}
