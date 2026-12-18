use parking_lot::Mutex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tsubasa_core::crypto::handshake_key;
use tsubasa_core::stream::bbr::{BbrMode, RateSample, StreamBBR};
use tsubasa_core::stream::wire::{
    StreamAckRange, StreamByteQueue, StreamFrameType, StreamRangeSet, StreamReorderTracker,
    StreamWireCodec,
};
use tsubasa_core::{
    decode_hex, derive_psk_hex, encode_hex, FECDecoder, FECEncoder, FrameCodec, NodeConfig,
    ObfsMode, Obfuscator, ReorderBuffer, RepairMeta, ReplayVerdict, ReplayWindow, SplitRules,
    StreamConfig, StreamConn, TsubasaEngine, TunnelConfig,
};

#[test]
fn golden_vectors_vs_go_and_split_rules() {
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

    // 2. HKDF-Expand handshakeKey
    let psk = decode_hex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039").unwrap();
    let bind = b"0123456789abcdef0123456789abcdef";
    let hk = handshake_key(&psk, bind);
    assert_eq!(
        encode_hex(&hk),
        "e1d8acb3ce5085ef80b00f00d08af6cfbe2626a1148e3d4cd239cd2445bf6139"
    );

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

    // 4. GF(256) SplitMix64 FEC Encoder (mixed=false & mixed=true) + FrameCodec + Decoder erasure recovery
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

    // Mixed SplitMix64 coefficients (used by Tail-FEC)
    let mut enc_m = FECEncoder::new();
    enc_m.mixed = true;
    enc_m.add_source(s0.clone());
    enc_m.add_source(s1.clone());
    enc_m.add_source(s2.clone());
    let (metas_m, coded_m) = enc_m.seal(2);
    assert!(metas_m[0].mixed && metas_m[1].mixed);
    assert_eq!(
        encode_hex(&coded_m[0]),
        "00614e40f2988e821c76e2c6d7dc179bdbfdd780ca07ec6b7e60f9781280ca78a655"
    );
    assert_eq!(
        encode_hex(&coded_m[1]),
        "0009c329485f6f8e80c57a35b05bfbf216c7b09256e187f469e31a127c92561243d4"
    );

    let mut dec_m = FECDecoder::new(8, 1024 * 1024);
    let _ = dec_m.add_source(0, 1, &s1);
    let _ = dec_m.add_repair(metas_m[0], &coded_m[0]);
    let rec_m = dec_m.add_repair(metas_m[1], &coded_m[1]);
    assert_eq!(rec_m.len(), 2);
    let by_idx_m: HashMap<usize, Vec<u8>> = rec_m.into_iter().map(|s| (s.idx, s.payload)).collect();
    assert_eq!(by_idx_m[&0], s0);
    assert_eq!(by_idx_m[&2], s2);

    let df = FrameCodec::build_data(b"hello", 42, 16).unwrap();
    assert_eq!(encode_hex(&df), "0100050000002a68656c6c6f00000000");
    let rf = FrameCodec::build_fec_repair(
        metas[0].gen,
        metas[0].k,
        metas[0].e,
        metas[0].seed,
        &coded[0],
        0,
    );
    assert_eq!(
        encode_hex(&rf),
        "08000000000003002200000000004971f5d5b10000003cf1be0f59dabe00320f6eadec9f1da3a22104526ead045c89"
    );
    let sf = FrameCodec::build_stream(0x11223344, b"abc", 0).unwrap();
    let parsed_sf = FrameCodec::parse(&sf).unwrap();
    assert_eq!(parsed_sf.token, 0x11223344);
    assert_eq!(parsed_sf.data, b"abc");

    let mut dec = FECDecoder::new(64, 4 * 1024 * 1024);
    let direct = dec.add_source(0, 1, &s1);
    let r0 = dec.add_repair(metas[0], &coded[0]);
    let r1 = dec.add_repair(metas[1], &coded[1]);
    assert_eq!(direct.len(), 1);
    assert!(r0.is_empty());
    assert_eq!(r1.len(), 2);
    let by_idx: HashMap<usize, Vec<u8>> = r1.into_iter().map(|s| (s.idx, s.payload)).collect();
    assert_eq!(by_idx[&0], s0);
    assert_eq!(by_idx[&2], s2);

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
    assert!(rules.is_direct_public_ipv4(u32::from(Ipv4Addr::new(114, 114, 114, 114))));
    assert!(!rules.is_direct_public_ipv4(u32::from(Ipv4Addr::new(1, 1, 1, 1))));
    assert!(!rules.is_direct_public_ipv4(u32::from(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(!rules.is_direct_public_ipv4(u32::from(Ipv4Addr::new(127, 0, 0, 1))));
    assert!(!rules.is_direct_public_ipv4(u32::from(Ipv4Addr::new(192, 168, 1, 1))));
    assert!(rules.is_direct_domain("www.baidu.com"));
    assert!(rules.is_direct_domain("foo.cn."));
    assert!(!rules.is_direct_domain("github.com"));

    let uri = "tsubasa://secret-pw@example.net:15300?obfs=quic&hop=15000-15999&sni=cdn.example.net#Tokyo";
    let parsed = NodeConfig::parse_import(uri, "").unwrap();
    assert_eq!(parsed.server, "example.net:15300");
    assert_eq!(parsed.password, "secret-pw");
    assert_eq!(parsed.tcp_sni, "cdn.example.net");
    assert_eq!(parsed.name, "Tokyo");
    let reparsed = NodeConfig::parse_import(&parsed.share_uri(), "").unwrap();
    assert_eq!(reparsed.server, parsed.server);
    assert_eq!(reparsed.password, parsed.password);
    assert_eq!(reparsed.name, parsed.name);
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

    // Worst-case 50% unrecoverable loss storm
    let mut storm = FECDecoder::new(2048, max_dec_bytes);
    storm.set_retention(2048, Duration::from_secs(10), Some(max_dec_bytes));
    let mut storm_peak = 0usize;
    for g in 0..800u32 {
        for idx in 0..8usize {
            let _ = storm.add_source(g, idx, &payload);
        }
        storm_peak = storm_peak.max(storm.current_held_bytes());
    }
    assert!(storm_peak <= max_dec_bytes + 65536);
    assert!(storm.current_held_bytes() <= max_dec_bytes);
}

#[derive(Deserialize)]
struct InteropPorts {
    udp_port: u16,
    lossy_port: u16,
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
    reader.read_line(&mut first_line).expect("read interopserver ports");
    let ports: InteropPorts = serde_json::from_str(first_line.trim()).expect("parse interop ports");

    let psk_hex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039".to_string();
    let handle = tokio::runtime::Handle::current();

    // A. UDP + QUIC + 4-path + FEC + HARQ
    {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        let cfg = TunnelConfig {
            name: "Go-UDP-4Path".into(),
            server: format!("127.0.0.1:{}", ports.udp_port),
            psk_hex: psk_hex.clone(),
            tun_addr: "10.9.0.42/24".into(),
            tun_mtu: 1280,
            transport: "udp".into(),
            tcp_sni: String::new(),
            tcp_insecure: false,
            port_hop: String::new(),
            port_hop_interval: "120s".into(),
            paths: 4,
            obfs_enabled: true,
            obfs_prefix: "quic".into(),
            fec_enabled: true,
            fec_gen: 8,
            fec_min: 2,
            fec_max: 4,
            fec_target: 0.001,
            fec_harq: true,
            reorder: true,
            keepalive: "15s".into(),
            dns: vec!["1.1.1.1".into()],
            max_wire: 1360,
            routing_policy: "rule".into(),
        };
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
                    if m.len() >= 80 {
                        n_cb.notify_one();
                    }
                }),
            )
            .await
            .expect("UDP start");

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
        assert_eq!(snap.transport, "udp+bbr");
        assert!(streams_ok, "CAP_STREAM must be negotiated against Go rc.2.1");
        assert_eq!(snap.paths.len(), 4);
    }

    // B. 14% Artificial Erasure -> Rust GF(256) FEC + HARQ Recovery
    {
        let engine = TsubasaEngine::new(handle.clone());
        let received = Arc::new(Mutex::new(HashSet::<u32>::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let rec_cb = Arc::clone(&received);
        let n_cb = Arc::clone(&notify);

        let cfg = TunnelConfig {
            name: "Go-UDP-Lossy".into(),
            server: format!("127.0.0.1:{}", ports.lossy_port),
            psk_hex: psk_hex.clone(),
            tun_addr: "10.9.0.42/24".into(),
            tun_mtu: 1280,
            transport: "udp".into(),
            tcp_sni: String::new(),
            tcp_insecure: false,
            port_hop: String::new(),
            port_hop_interval: "120s".into(),
            paths: 1,
            obfs_enabled: true,
            obfs_prefix: "quic".into(),
            fec_enabled: true,
            fec_gen: 8,
            fec_min: 2,
            fec_max: 4,
            fec_target: 0.001,
            fec_harq: true,
            reorder: true,
            keepalive: "15s".into(),
            dns: vec!["1.1.1.1".into()],
            max_wire: 1360,
            routing_policy: "rule".into(),
        };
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

        let cfg = TunnelConfig {
            name: "Go-TCP-TLS".into(),
            server: format!("127.0.0.1:{}", ports.tls_port),
            psk_hex: psk_hex.clone(),
            tun_addr: "10.9.0.42/24".into(),
            tun_mtu: 1280,
            transport: "tcp".into(),
            tcp_sni: ports.sni.clone(),
            tcp_insecure: true,
            port_hop: String::new(),
            port_hop_interval: "120s".into(),
            paths: 1,
            obfs_enabled: false,
            obfs_prefix: "none".into(),
            fec_enabled: false,
            fec_gen: 16,
            fec_min: 1,
            fec_max: 4,
            fec_target: 0.001,
            fec_harq: false,
            reorder: false,
            keepalive: "15s".into(),
            dns: vec!["1.1.1.1".into()],
            max_wire: 1360,
            routing_policy: "rule".into(),
        };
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
        for (k, v) in &sent {
            assert_eq!(got.get(k), Some(v));
        }
        assert_eq!(snap.transport, "tcp/tls");
    }

    // D. Native Rust Streams (BBR + Tail-FEC) <-> Real Go rc.2.1 `-streams` over 14% Loss Proxy!
    if !ports.tcp_echo_addr.is_empty() && !ports.tcp_bulk_addr.is_empty() {
        let engine = TsubasaEngine::new(handle.clone());
        let cfg = TunnelConfig {
            name: "Go-Streams-Lossy".into(),
            server: format!("127.0.0.1:{}", ports.lossy_port),
            psk_hex: psk_hex.clone(),
            tun_addr: "10.9.0.42/24".into(),
            tun_mtu: 1280,
            transport: "udp".into(),
            tcp_sni: String::new(),
            tcp_insecure: false,
            port_hop: String::new(),
            port_hop_interval: "120s".into(),
            paths: 1,
            obfs_enabled: true,
            obfs_prefix: "quic".into(),
            fec_enabled: true,
            fec_gen: 8,
            fec_min: 2,
            fec_max: 4,
            fec_target: 0.001,
            fec_harq: true,
            reorder: true,
            keepalive: "15s".into(),
            dns: vec!["1.1.1.1".into()],
            max_wire: 1360,
            routing_policy: "rule".into(),
        };
        engine.start(cfg, Arc::new(|_| {})).await.expect("Streams UDP start");
        assert!(
            engine.streams_available(),
            "CAP_STREAM should be negotiated over lossy proxy"
        );

        // D-1: 1-RTT Stream echo + 256 KiB bidirectional upload/download over 14% loss
        let echo_stream = engine
            .open_stream(&ports.tcp_echo_addr)
            .expect("open echo stream");
        let msg = b"hello-tsubasa-rc21-rust-streams-over-14pct-loss!".to_vec();
        echo_stream.write(&msg).await.expect("write echo");
        echo_stream.close_write();
        let mut echoed = Vec::new();
        loop {
            let chunk = echo_stream
                .read(4096, Some(Duration::from_secs(5)))
                .await
                .expect("read echo");
            if chunk.is_empty() {
                break;
            }
            echoed.extend_from_slice(&chunk);
        }
        echo_stream.close();
        assert_eq!(echoed, msg, "1-RTT stream echo mismatch over 14% loss");

        // D-1b: 256 KiB upload -> echo -> download over 14% loss (exercises Rust BBR sender + SACK + FIN).
        // Use a dedicated local TCP echo server on the routable IP that defers `shutdown` until
        // the client drains all 256 KiB (avoiding macOS self-connect `CloseWrite` early-FIN quirk
        // when the entire 256 KiB write fits in the kernel socket buffer).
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
            assert_eq!(uploaded, expected_upload, "server-side 256 KiB upload mismatch");
            tokio::io::AsyncWriteExt::write_all(&mut sock, &uploaded)
                .await
                .expect("write echoed 256 KiB");
            let _ = drained_rx.await;
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut sock).await;
        });

        let up_stream = engine
            .open_stream(&echo_256k_addr)
            .expect("open 256 KiB echo stream");
        let up_writer = up_stream.clone();
        let up_data = up_payload.clone();
        let write_task = tokio::spawn(async move {
            up_writer.write(&up_data).await.expect("write 256 KiB");
            up_writer.close_write();
        });
        let mut echoed_256k = Vec::with_capacity(up_size);
        while echoed_256k.len() < up_size {
            let chunk = up_stream
                .read(32768, Some(Duration::from_secs(10)))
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
            .expect("read 256 KiB echo EOF");
        assert!(eof_chunk.is_empty(), "expected clean EOF after 256 KiB echo");
        write_task.await.expect("write task join");
        echo_srv_task.await.expect("echo server task join");
        up_stream.close();
        assert_eq!(echoed_256k, up_payload, "256 KiB bidirectional echo mismatch");
        println!(
            "[PASS] Rust Streams 256 KiB bidirectional upload+echo over 14% loss: {}/{} B byte-exact",
            echoed_256k.len(),
            up_size
        );

        // D-2: 2 MiB bulk download through Go rc.2.1 BBR + Tail-FEC under 14% packet loss!
        let bulk_size: usize = 2 * 1024 * 1024;
        let bulk_stream = engine
            .open_stream(&ports.tcp_bulk_addr)
            .expect("open bulk stream");
        let size_hdr = (bulk_size as u32).to_be_bytes();
        let t0 = Instant::now();
        bulk_stream.write(&size_hdr).await.expect("write bulk size");
        bulk_stream.close_write();
        let mut received = Vec::with_capacity(bulk_size);
        while received.len() < bulk_size {
            let chunk = bulk_stream
                .read(65536, Some(Duration::from_secs(12)))
                .await
                .expect("read bulk");
            if chunk.is_empty() {
                break;
            }
            received.extend_from_slice(&chunk);
        }
        let elapsed_ms = t0.elapsed().as_millis().max(1);
        bulk_stream.close();

        assert_eq!(received.len(), bulk_size, "2 MiB bulk length mismatch");
        for (i, &b) in received.iter().enumerate() {
            let expected = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
            assert_eq!(b, expected, "2 MiB bulk byte mismatch at offset {i}");
        }
        let st = engine.stream_stats().expect("stream stats");
        let mbps = (received.len() as f64 * 8.0) / (elapsed_ms as f64 * 1000.0);
        println!(
            "[PASS] Rust Streams 2 MiB bulk over 14% loss: {}/{} B byte-exact in {}ms ({:.1} Mbps, rebuilt={}, lost={})",
            received.len(),
            bulk_size,
            elapsed_ms,
            mbps,
            st.tail_rebuilt,
            st.lost
        );
        engine.stop();
    }

    // E. LocalTCPBridge Raw IPv4 TCP -> TsubasaStream -> Real Go rc.2.1 `-streams` Echo Server!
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
                    b"LocalTCPBridge-TUN-to-BBR-Stream-100%-Native-Rust!".to_vec();

                struct BridgeState {
                    syn_ack_seq: Option<u32>,
                    received_payload: Vec<u8>,
                    saw_fin: bool,
                }
                let b_state = Arc::new(Mutex::new(BridgeState {
                    syn_ack_seq: None,
                    received_payload: Vec::new(),
                    saw_fin: false,
                }));
                let syn_notify = Arc::new(tokio::sync::Notify::new());
                let data_notify = Arc::new(tokio::sync::Notify::new());

                let cfg = TunnelConfig {
                    name: "Go-TCPBridge".into(),
                    server: format!("127.0.0.1:{}", ports.udp_port),
                    psk_hex: psk_hex.clone(),
                    tun_addr: "10.9.0.42/24".into(),
                    tun_mtu: 1280,
                    transport: "udp".into(),
                    tcp_sni: String::new(),
                    tcp_insecure: false,
                    port_hop: String::new(),
                    port_hop_interval: "120s".into(),
                    paths: 2,
                    obfs_enabled: true,
                    obfs_prefix: "quic".into(),
                    fec_enabled: true,
                    fec_gen: 8,
                    fec_min: 1,
                    fec_max: 4,
                    fec_target: 0.001,
                    fec_harq: true,
                    reorder: true,
                    keepalive: "15s".into(),
                    dns: vec!["1.1.1.1".into()],
                    max_wire: 1360,
                    routing_policy: "rule".into(),
                };

                let bs_cb = Arc::clone(&b_state);
                let sn_cb = Arc::clone(&syn_notify);
                let dn_cb = Arc::clone(&data_notify);
                let exp_len = expected_payload.len();
                engine
                    .start(
                        cfg,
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
                                    if (flags & 0x01) != 0 {
                                        st.saw_fin = true;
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

                // 1. Send SYN -> intercepted by LocalTCPBridge -> opens TsubasaStream
                engine.push_packets(&[make_synthetic_tcp_packet(
                    src_ip, src_port, dst_ip, dst_port, client_isn, 0, 0x02, 65535, &[],
                )]);
                let _ = tokio::time::timeout(Duration::from_secs(3), syn_notify.notified()).await;
                let srv_seq = b_state.lock().syn_ack_seq.expect("expected SYN-ACK from LocalTCPBridge");

                // 2. Send ACK + PSH(expected_payload) + FIN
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
                assert_eq!(
                    got_payload, expected_payload,
                    "LocalTCPBridge TUN IPv4 TCP -> TsubasaStream -> Go rc.2.1 echo mismatch"
                );
                println!(
                    "[PASS] Rust LocalTCPBridge (TUN IPv4 TCP -> TsubasaStream -> Go rc.2.1): SYN-ACK + byte-exact echo ({} B)",
                    got_payload.len()
                );
            }
        }
    }

    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_wire_bbr_and_tail_fec_unit_tests() {
    // 1. StreamWireCodec roundtrip for all frame types + SACK + uvarint edge cases
    let mut pkt = Vec::new();
    StreamWireCodec::append_uvarint(&mut pkt, 16_385);
    StreamWireCodec::append_open(&mut pkt, 1, "example.com:443");
    StreamWireCodec::append_stream_header(&mut pkt, 1, 0, 5, true);
    pkt.extend_from_slice(b"hello");
    StreamWireCodec::append_max_data(&mut pkt, 0, 32 << 20);
    StreamWireCodec::append_reset(&mut pkt, 3, 4);
    StreamWireCodec::append_ack_freq(&mut pkt, 7, 4, 2500);
    StreamWireCodec::append_rebuilt(&mut pkt, 100, 0b10101);
    StreamWireCodec::append_repair(&mut pkt, 50, 0b111, 0xDEAD_BEEF, &[1, 2, 3, 4]);
    StreamWireCodec::append_ack(
        &mut pkt,
        &[
            StreamAckRange { lo: 20, hi: 25 },
            StreamAckRange { lo: 10, hi: 15 },
            StreamAckRange { lo: 1, hi: 5 },
        ],
        1234,
    );
    pkt.push(StreamFrameType::Ping as u8);

    let (pn, frames) = StreamWireCodec::parse_packet(&pkt).expect("parse packet");
    assert_eq!(pn, 16_385);
    assert_eq!(frames.len(), 9);
    assert_eq!(frames[0].frame_type, StreamFrameType::Open);
    assert_eq!(frames[0].addr, "example.com:443");
    assert_eq!(frames[1].frame_type, StreamFrameType::Stream);
    assert!(frames[1].fin);
    assert_eq!(frames[1].data, b"hello");
    assert_eq!(frames[2].max, 32 << 20);
    assert_eq!(frames[3].code, 4);
    assert_eq!((frames[4].id, frames[4].max, frames[4].off), (7, 4, 2500));
    assert_eq!((frames[5].off, frames[5].max), (100, 0b10101));
    assert_eq!(
        (frames[6].off, frames[6].max, frames[6].seed, frames[6].data.as_slice()),
        (50, 0b111, 0xDEAD_BEEF, &[1, 2, 3, 4][..])
    );
    assert_eq!(frames[7].ack_delay, 1234);
    assert_eq!(
        frames[7].ranges,
        vec![
            StreamAckRange { lo: 20, hi: 25 },
            StreamAckRange { lo: 10, hi: 15 },
            StreamAckRange { lo: 1, hi: 5 },
        ]
    );
    assert_eq!(frames[8].frame_type, StreamFrameType::Ping);

    // 2. StreamRangeSet merge / split / ack_ranges
    let mut rs = StreamRangeSet::new();
    rs.add(10, 20);
    rs.add(20, 30);
    assert!(rs.covers(10, 30));
    rs.remove(15, 25);
    assert!(rs.contains(14));
    assert!(!rs.contains(15));
    assert!(rs.contains(25));
    assert_eq!(rs.total_size(), 10);
    assert_eq!(
        rs.ack_ranges(4),
        vec![
            StreamAckRange { lo: 25, hi: 29 },
            StreamAckRange { lo: 10, hi: 14 },
        ]
    );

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

    // 4. StreamReorderTracker widen + decay
    let t0 = Instant::now();
    let mut reo = StreamReorderTracker::new(t0);
    assert!(reo.count_rule());
    reo.declared(5, false);
    assert_eq!(reo.acked(&[StreamAckRange { lo: 5, hi: 5 }], t0), 1);
    assert!(!reo.count_rule());
    assert!(reo.extra_seconds(0.040) > 0.0);
    reo.decay(t0 + Duration::from_secs(5), 0.050);
    assert!(reo.count_rule());

    // 5. StreamBBR startup -> drain -> probeBW & random-loss compensation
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
    bbr.fate_of(0, 164_000, false);
    bbr.fate_of(0, 36_000, true);
    assert!(bbr.loss_factor() > 1.15);

    // 6. Tail-FEC receiver reconstruction via StreamConn (gen_coeffs_mixed 2-half decode + fRebuilt)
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
    let stream = sc.open("tail.test:80").expect("open");

    // Craft two peer STREAM packets (pn=1 and pn=2), encode 2 Tail-FEC repairs covering both,
    // deliver pn=1 + both repairs (dropping pn=2!), and verify pn=2 is reconstructed bit-for-bit!
    let mut p1 = Vec::new();
    StreamWireCodec::append_uvarint(&mut p1, 1);
    StreamWireCodec::append_stream_header(&mut p1, stream.id(), 0, 12, false);
    p1.extend_from_slice(b"first-chunk-");

    let mut p2 = Vec::new();
    StreamWireCodec::append_uvarint(&mut p2, 2);
    StreamWireCodec::append_stream_header(&mut p2, stream.id(), 12, 13, true);
    p2.extend_from_slice(b"rebuilt-tail!");

    let mut tail_enc = FECEncoder::new();
    tail_enc.mixed = true;
    for pkt_bytes in [&p1, &p2] {
        let h = pkt_bytes.len().div_ceil(2);
        tail_enc.add_source(pkt_bytes[..h].to_vec());
        tail_enc.add_source(pkt_bytes[h..].to_vec());
    }
    let (metas, coded) = tail_enc.seal(2);
    let mut rep_pkts = Vec::new();
    for (idx, (m, c)) in metas.into_iter().zip(coded.into_iter()).enumerate() {
        let mut rp = Vec::new();
        StreamWireCodec::append_uvarint(&mut rp, 3 + idx as u64);
        StreamWireCodec::append_repair(&mut rp, 1, 0b11, m.seed, &c);
        rep_pkts.push(rp);
    }

    // Deliver p1 + rep_pkts[0] + rep_pkts[1] (p2 is LOST!)
    sc.receive_batch(vec![p1, rep_pkts[0].clone(), rep_pkts[1].clone()]);
    let mut got = Vec::new();
    loop {
        let chunk = stream
            .read(4096, Some(Duration::from_secs(2)))
            .await
            .expect("read tail-rebuilt stream");
        if chunk.is_empty() {
            break;
        }
        got.extend_from_slice(&chunk);
    }
    assert_eq!(&got, b"first-chunk-rebuilt-tail!");
    // Wait for StreamConnLoop turn to finish `publish()` and emit ACK with fRebuilt (0x08).
    let mut saw_rebuilt_frame = false;
    let mut rebuilt_stat = 0u64;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        rebuilt_stat = sc.stats().tail_rebuilt;
        saw_rebuilt_frame = sent_from_conn.lock().iter().any(|wire| {
            StreamWireCodec::parse_packet(wire)
                .map(|(_, fs)| fs.iter().any(|f| f.frame_type == StreamFrameType::Rebuilt))
                .unwrap_or(false)
        });
        if rebuilt_stat == 1 && saw_rebuilt_frame {
            break;
        }
    }
    assert_eq!(rebuilt_stat, 1, "expected 1 packet rebuilt by Tail-FEC");
    assert!(saw_rebuilt_frame, "expected client to emit fRebuilt (0x08) frame");
    stream.close();
    sc.close();
}
