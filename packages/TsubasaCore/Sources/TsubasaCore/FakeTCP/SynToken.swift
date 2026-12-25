// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation
import os

/// Fake-TCP SYN-ISN authentication token matching `third_party/tsubasa/relay/syntoken.go` bit-for-bit.
///
/// Layout: `ISN = (nonce16 << 16) | HMAC-SHA256(HKDF-Expand(psk, "tsubasa fake-TCP SYN", 32), minute_u64 || nonce16)[:2]`.
public enum FakeTCPSynToken {
    public static let minuteSeconds: Int64 = 60
    public static let skewMinutes: Int64 = 2

    public static func synKey(psk: Data) -> SymmetricKey {
        let k = TsubasaCrypto.hkdfExpandSHA256(
            prk: psk,
            info: Data("tsubasa fake-TCP SYN".utf8),
            length: 32
        )
        return SymmetricKey(data: k)
    }

    public static func token(key: SymmetricKey, minute: Int64, nonce: UInt16) -> UInt32 {
        var msg = [UInt8](repeating: 0, count: 10)
        let m = UInt64(bitPattern: minute)
        for i in 0..<8 {
            msg[i] = UInt8(truncatingIfNeeded: m >> UInt64((7 - i) * 8))
        }
        msg[8] = UInt8(nonce >> 8)
        msg[9] = UInt8(nonce & 0xFF)
        let mac = Data(HMAC<SHA256>.authenticationCode(for: msg, using: key))
        let tag = (UInt32(mac[0]) << 8) | UInt32(mac[1])
        return (UInt32(nonce) << 16) | tag
    }

    /// Always signs the Fake-TCP SYN ISN with `SynToken`, matching `tsubasa v312.25`
    /// (`relay/syntoken.go`), so servers with `-look` or `-look-site` never misclassify
    /// `-obfs` Fake-TCP clients as strangers. 100% backward compatible with `v310.34`.
    public static func makeISN(psk: Data, lookEnabled: Bool = true, nowUnix: Int64 = Int64(Date().timeIntervalSince1970)) -> UInt32 {
        _ = lookEnabled
        let rb = TsubasaCrypto.randomBytes(2)
        let nonce = (UInt16(rb[0]) << 8) | UInt16(rb[1])
        return token(key: synKey(psk: psk), minute: nowUnix / minuteSeconds, nonce: nonce)
    }

    /// Verifies a SYN-ISN token within `±skewMinutes` (for unit tests and peer checks).
    public static func verify(
        isn: UInt32,
        psk: Data,
        nowUnix: Int64 = Int64(Date().timeIntervalSince1970)
    ) -> Bool {
        let key = synKey(psk: psk)
        let minute = nowUnix / minuteSeconds
        let nonce = UInt16(truncatingIfNeeded: isn >> 16)
        for d in -skewMinutes...skewMinutes {
            if token(key: key, minute: minute + d, nonce: nonce) == isn {
                return true
            }
        }
        return false
    }
}
