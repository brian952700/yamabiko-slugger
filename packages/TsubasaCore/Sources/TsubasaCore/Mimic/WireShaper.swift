// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CommonCrypto
import Foundation
import os

/// Common outer wire-shaping interface adopted by legacy 17B `Obfuscator`,
/// Chrome QUIC `-look quic` 9B/1B `MimicDataShaper`, and Fake-TCP `-look` 5B `RecordShaper`.
public protocol WireShaper: AnyObject, Sendable {
    var overhead: Int { get }
    func wrap(_ pkt: Data) -> Data
    func unwrap(_ pkt: Data) throws -> Data
}

/// Pooled single-block AES-128-ECB / AES-256-ECB helper backed by Apple `CommonCrypto`.
final class AESBlockCipher: @unchecked Sendable {
    private final class Box: @unchecked Sendable {
        let ref: CCCryptorRef
        init(ref: CCCryptorRef) { self.ref = ref }
        deinit { CCCryptorRelease(ref) }
    }

    private let keyBytes: [UInt8]
    private let pool = OSAllocatedUnfairLock<[Box]>(initialState: [])

    init(key: Data) {
        precondition(key.count == kCCKeySizeAES128 || key.count == kCCKeySizeAES256, "AESBlockCipher: invalid key length \(key.count)")
        self.keyBytes = Array(key)
    }

    /// Encrypts a single 16-byte block in ECB mode.
    func encryptBlock(_ block: [UInt8]) -> [UInt8] {
        precondition(block.count >= 16)
        var out = [UInt8](repeating: 0, count: 16)
        block.withUnsafeBufferPointer { srcBuf in
            out.withUnsafeMutableBufferPointer { dstBuf in
                encryptBlock(src: srcBuf.baseAddress!, dst: dstBuf.baseAddress!)
            }
        }
        return out
    }

    func encryptBlock(src: UnsafePointer<UInt8>, dst: UnsafeMutablePointer<UInt8>) {
        let box: Box
        if let reused = pool.withLock({ $0.popLast() }) {
            box = reused
        } else {
            var cryptor: CCCryptorRef?
            let st = keyBytes.withUnsafeBytes { raw in
                CCCryptorCreateWithMode(
                    CCOperation(kCCEncrypt),
                    CCMode(kCCModeECB),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCPadding(ccNoPadding),
                    nil,
                    raw.baseAddress,
                    keyBytes.count,
                    nil,
                    0,
                    0,
                    0,
                    &cryptor
                )
            }
            precondition(st == kCCSuccess && cryptor != nil, "AESBlockCipher create failed: \(st)")
            box = Box(ref: cryptor!)
        }

        var moved = 0
        let st = CCCryptorUpdate(box.ref, src, 16, dst, 16, &moved)
        precondition(st == kCCSuccess && moved == 16, "AESBlockCipher update failed: \(st)")

        pool.withLock { p in
            if p.count < 8 {
                p.append(box)
            }
        }
    }
}

/// Deterministic continuous big-endian AES-CTR stream cipher matching Go `cipher.NewCTR`
/// across arbitrary partial-block chunk boundaries on all Apple OS versions.
public final class AESCTRStream: @unchecked Sendable {
    private let blockCipher: AESBlockCipher
    private struct State {
        var counter: [UInt8]
        var keystream: [UInt8] = [UInt8](repeating: 0, count: 16)
        var ksPos: Int = 16
    }
    private let lock: OSAllocatedUnfairLock<State>

    public init(key: Data, iv: Data = Data(count: 16)) {
        precondition(iv.count == 16, "AESCTRStream: IV must be 16 bytes")
        self.blockCipher = AESBlockCipher(key: key)
        self.lock = OSAllocatedUnfairLock(initialState: State(counter: Array(iv)))
    }

    public func xorInPlace(_ bytes: inout [UInt8], range: Range<Int>? = nil) {
        let r = range ?? (0..<bytes.count)
        guard !r.isEmpty else { return }
        lock.withLockUnchecked { st in
            for i in r {
                if st.ksPos == 16 {
                    st.keystream = blockCipher.encryptBlock(st.counter)
                    st.ksPos = 0
                    Self.incrementBE128(&st.counter)
                }
                bytes[i] ^= st.keystream[st.ksPos]
                st.ksPos += 1
            }
        }
    }

    public func xor(_ data: Data) -> Data {
        guard !data.isEmpty else { return Data() }
        var bytes = Array(data)
        xorInPlace(&bytes)
        return Data(bytes)
    }

    private static func incrementBE128(_ ctr: inout [UInt8]) {
        var idx = 15
        while idx >= 0 {
            ctr[idx] &+= 1
            if ctr[idx] != 0 { break }
            idx -= 1
        }
    }
}
