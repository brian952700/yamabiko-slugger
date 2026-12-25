// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CommonCrypto
import CryptoKit
import Foundation
import os

/// Outer datagram obfuscation matching `tsubasa/internal/obfs` bit-for-bit.
///
/// Layout (constant 17-byte overhead in every mode):
/// `[prefix: 5][nonce: 12][body XOR AES-256-CTR(key, nonce || 0x00000000)]`
public enum ObfsMode: String, Codable, CaseIterable, Sendable {
    case quic = "quic"
    case dtls = "dtls"
    case tls = "tls"
    case plain = "none"

    public init(fromWireName s: String) {
        switch s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "quic": self = .quic
        case "dtls": self = .dtls
        case "tls": self = .tls
        case "none", "plain", "": self = .plain
        default: self = .quic
        }
    }
}

public enum ObfsError: Error, LocalizedError {
    case shortDatagram
    case cryptorFailed(CCCryptorStatus)

    public var errorDescription: String? {
        switch self {
        case .shortDatagram: return "obfs: datagram shorter than 17-byte header"
        case .cryptorFailed(let st): return "obfs: CommonCrypto AES-CTR error \(st)"
        }
    }
}

public final class Obfuscator: WireShaper, @unchecked Sendable {
    public static let prefixLen = 5
    public static let nonceLen = 12
    public static let overhead = prefixLen + nonceLen // 17

    public var overhead: Int { Self.overhead }

    private final class CryptorBox: @unchecked Sendable {
        let ref: CCCryptorRef
        init(ref: CCCryptorRef) { self.ref = ref }
        deinit { CCCryptorRelease(ref) }
    }

    private let keyBytes: [UInt8]
    private let shortBlockCipher: AESBlockCipher
    private let cidMask: (UInt8, UInt8, UInt8, UInt8)
    private let modeLock: OSAllocatedUnfairLock<ObfsMode>
    private let cryptorPool = OSAllocatedUnfairLock<[CryptorBox]>(initialState: [])

    public init(psk: Data, mode: ObfsMode = .quic) {
        var keyInput = Data("tsubasa-obfs-v1\0".utf8)
        keyInput.append(psk)
        let keyHash = Data(SHA256.hash(data: keyInput))
        self.keyBytes = Array(keyHash)
        self.shortBlockCipher = AESBlockCipher(key: keyHash)

        var cidInput = Data("tsubasa-cid-v1\0".utf8)
        cidInput.append(psk)
        let cidHash = Array(SHA256.hash(data: cidInput))
        self.cidMask = (cidHash[0], cidHash[1], cidHash[2], cidHash[3])
        self.modeLock = OSAllocatedUnfairLock(initialState: mode)
    }

    public var mode: ObfsMode {
        get { modeLock.withLock { $0 } }
        set { modeLock.withLock { $0 = newValue } }
    }

    /// Returns `true` when this obfuscator mode is compatible with `Cap312` `obfs.Short`
    /// (`none`/`plain` = 0B overhead, `tls` = 5B TLS record header).
    /// Legacy `quic`/`dtls` prefix modes MUST withhold `Cap312` so `v312.25` servers use legacy `obfs.Obfuscator`.
    public var supportsCap312: Bool {
        let m = mode
        return m == .plain || m == .tls
    }

    /// Returns a `ShortObfuscator` sharing this obfuscator's key and mode (`third_party/tsubasa/internal/obfs/short.go`).
    public func short() -> ShortObfuscator {
        ShortObfuscator(parent: self)
    }

    /// Computes the first 8 mask bytes of `AES-256-ECB(obfsKey, sample12 || 0x00000000)`
    /// (identical to `cipher.NewCTR(aes256, sample12 || 0x00000000).XORKeyStream` block 0).
    fileprivate func shortHeaderMask(sample12: UnsafePointer<UInt8>) -> [UInt8] {
        var block = [UInt8](repeating: 0, count: 16)
        for i in 0..<Self.nonceLen {
            block[i] = sample12[i]
        }
        return shortBlockCipher.encryptBlock(block)
    }

    /// Wraps an inner wire datagram into an obfuscated UDP payload.
    public func wrap(_ pkt: Data) -> Data {
        let curMode = mode
        var out = Data(count: Self.overhead + pkt.count)
        let pktCount = pkt.count

        out.withUnsafeMutableBytes { outRaw in
            guard let dst = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }

            switch curMode {
            case .tls:
                let rlen = Self.nonceLen + pktCount
                dst[0] = 0x17
                dst[1] = 0x03
                dst[2] = 0x03
                dst[3] = UInt8(truncatingIfNeeded: rlen >> 8)
                dst[4] = UInt8(truncatingIfNeeded: rlen)
                _ = SecRandomCopyBytes(kSecRandomDefault, Self.nonceLen, dst.advanced(by: Self.prefixLen))

            case .quic:
                _ = SecRandomCopyBytes(kSecRandomDefault, Self.overhead, dst)
                dst[0] = 0x40 | (dst[0] & 0x3F)
                if pktCount >= 4 {
                    pkt.withUnsafeBytes { pRaw in
                        guard let p = pRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                        if (p[0] | p[1] | p[2] | p[3]) != 0 {
                            dst[1] = p[0] ^ cidMask.0
                            dst[2] = p[1] ^ cidMask.1
                            dst[3] = p[2] ^ cidMask.2
                            dst[4] = p[3] ^ cidMask.3
                        }
                    }
                }

            case .dtls:
                dst[0] = 0x17
                dst[1] = 0xFE
                dst[2] = 0xFD
                dst[3] = 0x00
                dst[4] = 0x01
                _ = SecRandomCopyBytes(kSecRandomDefault, Self.nonceLen, dst.advanced(by: Self.prefixLen))

            case .plain:
                _ = SecRandomCopyBytes(kSecRandomDefault, Self.overhead, dst)
            }

            if pktCount > 0 {
                pkt.withUnsafeBytes { pRaw in
                    guard let src = pRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                    try! aesCTRXOR(
                        nonce: dst.advanced(by: Self.prefixLen),
                        src: src,
                        dst: dst.advanced(by: Self.overhead),
                        count: pktCount
                    )
                }
            }
        }
        return out
    }

    /// Mode-agnostic unwrap: strips the 5-byte prefix and 12-byte nonce and XORs the body.
    public func unwrap(_ pkt: Data) throws -> Data {
        guard pkt.count >= Self.overhead else {
            throw ObfsError.shortDatagram
        }
        let bodyLen = pkt.count - Self.overhead
        var out = Data(count: bodyLen)
        if bodyLen == 0 {
            return out
        }
        try pkt.withUnsafeBytes { srcRaw in
            try out.withUnsafeMutableBytes { dstRaw in
                guard let src = srcRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                try aesCTRXOR(
                    nonce: src.advanced(by: Self.prefixLen),
                    src: src.advanced(by: Self.overhead),
                    dst: dst,
                    count: bodyLen
                )
            }
        }
        return out
    }

    /// Applies AES-256-CTR with big-endian counter (matching Go `cipher.NewCTR` with 12-byte nonce zero-padded to 16 bytes),
    /// pooling pre-expanded `CCCryptorRef` instances and resetting only the 16-byte IV per packet to avoid repeated key expansion.
    private func aesCTRXOR(
        nonce: UnsafePointer<UInt8>,
        src: UnsafePointer<UInt8>,
        dst: UnsafeMutablePointer<UInt8>,
        count: Int
    ) throws {
        var iv = [UInt8](repeating: 0, count: kCCBlockSizeAES128)
        for i in 0..<Self.nonceLen {
            iv[i] = nonce[i]
        }

        var maybeBox: CryptorBox?
        if let reused = cryptorPool.withLock({ $0.popLast() }),
           CCCryptorReset(reused.ref, iv) == kCCSuccess {
            maybeBox = reused
        }
        let box: CryptorBox
        if let ready = maybeBox {
            box = ready
        } else {
            var cryptor: CCCryptorRef?
            let createStatus = keyBytes.withUnsafeBytes { keyRaw in
                CCCryptorCreateWithMode(
                    CCOperation(kCCEncrypt),
                    CCMode(kCCModeCTR),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCPadding(ccNoPadding),
                    iv,
                    keyRaw.baseAddress,
                    kCCKeySizeAES256,
                    nil,
                    0,
                    0,
                    CCModeOptions(kCCModeOptionCTR_BE),
                    &cryptor
                )
            }
            guard createStatus == kCCSuccess, let ref = cryptor else {
                throw ObfsError.cryptorFailed(createStatus)
            }
            box = CryptorBox(ref: ref)
        }

        var outMoved = 0
        let updateStatus = CCCryptorUpdate(box.ref, src, count, dst, count, &outMoved)
        guard updateStatus == kCCSuccess, outMoved == count else {
            throw ObfsError.cryptorFailed(updateStatus)
        }

        cryptorPool.withLock { pool in
            if pool.count < 8 {
                pool.append(box)
            }
        }
    }
}

/// `Cap312` zero/five-byte short-header obfuscator matching `third_party/tsubasa/internal/obfs/short.go` bit-for-bit.
///
/// Masks ONLY the 8-byte `ShortHeader` by XORing with `AES-256(obfsKey, sealed[0..<12] || 0x00000000)[0..<8]`.
/// - `ModePlain`: 0 bytes overhead.
/// - `ModeTLS`: 5 bytes overhead (`0x17 0x03 0x03 len16`).
public final class ShortObfuscator: WireShaper, @unchecked Sendable {
    public static let headLen = TsubasaCrypto.shortHeader // 8
    public static let leastShort = headLen + 16           // 24

    private let parent: Obfuscator

    fileprivate init(parent: Obfuscator) {
        self.parent = parent
    }

    public var overhead: Int {
        parent.mode == .tls ? Obfuscator.prefixLen : 0
    }

    public func wrap(_ pkt: Data) -> Data {
        precondition(pkt.count >= Self.leastShort, "obfs.Short: packet shorter than header+tag")
        let addTLS = (parent.mode == .tls)
        let prefix = addTLS ? Obfuscator.prefixLen : 0
        var out = Data(count: prefix + pkt.count)
        let pktCount = pkt.count
        out.withUnsafeMutableBytes { outRaw in
            guard let dst = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            if addTLS {
                dst[0] = 0x17
                dst[1] = 0x03
                dst[2] = 0x03
                dst[3] = UInt8(truncatingIfNeeded: pktCount >> 8)
                dst[4] = UInt8(truncatingIfNeeded: pktCount)
            }
            pkt.withUnsafeBytes { srcRaw in
                guard let src = srcRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                let bodyDst = dst.advanced(by: prefix)
                memcpy(bodyDst, src, pktCount)
                let mask = parent.shortHeaderMask(sample12: bodyDst.advanced(by: Self.headLen))
                for i in 0..<Self.headLen {
                    bodyDst[i] ^= mask[i]
                }
            }
        }
        return out
    }

    public func unwrap(_ pkt: Data) throws -> Data {
        let stripped = Self.behind(pkt)
        guard stripped.count >= Self.leastShort else {
            throw ObfsError.shortDatagram
        }
        var out = Data(stripped)
        out.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            let mask = parent.shortHeaderMask(sample12: p.advanced(by: Self.headLen))
            for i in 0..<Self.headLen {
                p[i] ^= mask[i]
            }
        }
        return out
    }

    public func peekSID(_ pkt: Data) -> UInt32? {
        let stripped = Self.behind(pkt)
        guard stripped.count >= Self.leastShort else { return nil }
        return stripped.withUnsafeBytes { raw -> UInt32? in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            let mask = parent.shortHeaderMask(sample12: p.advanced(by: Self.headLen))
            let b0 = UInt32(p[0] ^ mask[0]) << 24
            let b1 = UInt32(p[1] ^ mask[1]) << 16
            let b2 = UInt32(p[2] ^ mask[2]) << 8
            let b3 = UInt32(p[3] ^ mask[3])
            return b0 | b1 | b2 | b3
        }
    }

    /// Strips a leading 5-byte TLS ApplicationData record header (`0x17 0x03 0x03 len16`)
    /// matching Go `obfs.behind`.
    public static func behind(_ pkt: Data) -> Data {
        guard pkt.count > Obfuscator.prefixLen else { return pkt }
        let base = pkt.startIndex
        if pkt[base] == 0x17 && pkt[base + 1] == 0x03 && pkt[base + 2] == 0x03 {
            let rlen = (Int(pkt[base + 3]) << 8) | Int(pkt[base + 4])
            if rlen == pkt.count - Obfuscator.prefixLen {
                return Data(pkt[(base + Obfuscator.prefixLen)..<pkt.endIndex])
            }
        }
        return pkt
    }
}
