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
use tsubasa_core::{
    decode_hex, derive_psk_hex, encode_hex, FECDecoder, FECEncoder, FrameCodec, NodeConfig,
    ObfsMode, Obfuscator, ReorderBuffer, RepairMeta, ReplayVerdict, ReplayWindow, SplitRules,
    TsubasaEngine, TunnelConfig,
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

    // 4. GF(256) FEC Encoder + FrameCodec + Decoder erasure recovery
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
            seed: 1
        }
    );
    assert_eq!(
        encode_hex(&coded[0]),
        "00e6b2bc4db965742d2b60ba3c9c1cad6c323cde8547db428ad6136d8fde856d80a7"
    );
    assert_eq!(
        metas[1],
        RepairMeta {
            gen: 0,
            k: 3,
            e: 34,
            seed: 40504
        }
    );
    assert_eq!(
        encode_hex(&coded[1]),
        "0099d618a786f1813bf78ef71efe8102afc71e86919cf9e310ec0ad76f8691d7eeb0"
    );

    let df = FrameCodec::build_data(b"hello", 42, 16).unwrap();
    assert_eq!(encode_hex(&df), "0100050000002a68656c6c6f00000000");
    let rf = FrameCodec::build_fec_repair(metas[0].gen, metas[0].k, metas[0].e, metas[0].seed, &coded[0], 0);
    assert_eq!(
        encode_hex(&rf),
        "0800000000000300220000000100e6b2bc4db965742d2b60ba3c9c1cad6c323cde8547db428ad6136d8fde856d80a7"
    );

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
        engine.stop();
        assert_eq!(got.len(), 80);
        for (k, v) in &sent {
            assert_eq!(got.get(k), Some(v));
        }
        assert_eq!(snap.transport, "udp");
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

    let _ = child.kill();
    let _ = child.wait();
}
