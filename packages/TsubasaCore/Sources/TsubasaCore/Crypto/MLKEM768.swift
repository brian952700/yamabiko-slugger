// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CTsubasaGF
import Foundation
import Security

public enum MLKEMError: Error, LocalizedError, Equatable {
    case invalidSeedLength
    case invalidEncapsulationKey
    case invalidCiphertextLength
    case randomFailed

    public var errorDescription: String? {
        switch self {
        case .invalidSeedLength: return "mlkem: seed must be 64 bytes"
        case .invalidEncapsulationKey: return "mlkem: invalid ML-KEM-768 encapsulation key"
        case .invalidCiphertextLength: return "mlkem: ciphertext must be 1088 bytes"
        case .randomFailed: return "mlkem: SecRandomCopyBytes failed"
        }
    }
}

/// FIPS 202 SHA-3 / SHAKE helpers backed by constant-time C99 `CTsubasaGF`.
public enum KeccakHash {
    public static func sha3_256(_ data: Data) -> Data {
        var out = [UInt8](repeating: 0, count: 32)
        data.withUnsafeBytes { raw in
            let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self)
            tsubasa_sha3_256(ptr, raw.count, &out)
        }
        return Data(out)
    }

    public static func sha3_512(_ data: Data) -> Data {
        var out = [UInt8](repeating: 0, count: 64)
        data.withUnsafeBytes { raw in
            let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self)
            tsubasa_sha3_512(ptr, raw.count, &out)
        }
        return Data(out)
    }

    public static func shake128(_ data: Data, outputLength: Int) -> Data {
        guard outputLength > 0 else { return Data() }
        var out = [UInt8](repeating: 0, count: outputLength)
        data.withUnsafeBytes { raw in
            let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self)
            tsubasa_shake128(ptr, raw.count, &out, outputLength)
        }
        return Data(out)
    }

    public static func shake256(_ data: Data, outputLength: Int) -> Data {
        guard outputLength > 0 else { return Data() }
        var out = [UInt8](repeating: 0, count: outputLength)
        data.withUnsafeBytes { raw in
            let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self)
            tsubasa_shake256(ptr, raw.count, &out, outputLength)
        }
        return Data(out)
    }
}

/// FIPS 203 final ML-KEM-768 backed by constant-time C99 in `CTsubasaGF`.
public enum MLKEM768 {
    public static let seedSize = Int(TSUBASA_MLKEM768_SEED_SIZE)         // 64
    public static let encapsulationKeySize = Int(TSUBASA_MLKEM768_EK_SIZE) // 1184
    public static let decapsulationKeySize = Int(TSUBASA_MLKEM768_DK_SIZE) // 2400
    public static let ciphertextSize = Int(TSUBASA_MLKEM768_CT_SIZE)     // 1088
    public static let sharedKeySize = Int(TSUBASA_MLKEM768_SS_SIZE)      // 32

    public struct EncapsulationKey: Sendable, Equatable {
        public let bytes: Data

        public init(bytes: Data) throws {
            guard bytes.count == MLKEM768.encapsulationKeySize else {
                throw MLKEMError.invalidEncapsulationKey
            }
            let rc: Int32 = bytes.withUnsafeBytes { raw in
                guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return -1 }
                return tsubasa_mlkem768_validate_ek(p)
            }
            guard rc == 0 else {
                throw MLKEMError.invalidEncapsulationKey
            }
            self.bytes = Data(bytes)
        }

        public func encapsulate() throws -> (sharedKey: Data, ciphertext: Data) {
            var m = [UInt8](repeating: 0, count: 32)
            defer {
                m.withUnsafeMutableBytes { raw in
                    tsubasa_secure_zero(raw.baseAddress, raw.count)
                }
            }
            guard SecRandomCopyBytes(kSecRandomDefault, m.count, &m) == errSecSuccess else {
                throw MLKEMError.randomFailed
            }
            return try encapsulate(randomness: Data(m))
        }

        public func encapsulate(randomness m: Data) throws -> (sharedKey: Data, ciphertext: Data) {
            guard m.count == 32 else { throw MLKEMError.invalidSeedLength }
            var ct = [UInt8](repeating: 0, count: MLKEM768.ciphertextSize)
            var ss = [UInt8](repeating: 0, count: MLKEM768.sharedKeySize)
            let rc: Int32 = bytes.withUnsafeBytes { ekRaw in
                m.withUnsafeBytes { mRaw in
                    guard let ekPtr = ekRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          let mPtr = mRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                        return -1
                    }
                    return tsubasa_mlkem768_encaps_derand(ekPtr, mPtr, &ct, &ss)
                }
            }
            guard rc == 0 else {
                throw MLKEMError.invalidEncapsulationKey
            }
            return (Data(ss), Data(ct))
        }
    }

    public final class DecapsulationKey: @unchecked Sendable {
        private var dkBytes: [UInt8]
        public let encapsulationKey: EncapsulationKey

        public init() throws {
            var seed = [UInt8](repeating: 0, count: MLKEM768.seedSize)
            defer {
                seed.withUnsafeMutableBytes { raw in
                    tsubasa_secure_zero(raw.baseAddress, raw.count)
                }
            }
            guard SecRandomCopyBytes(kSecRandomDefault, seed.count, &seed) == errSecSuccess else {
                throw MLKEMError.randomFailed
            }
            var ek = [UInt8](repeating: 0, count: MLKEM768.encapsulationKeySize)
            var dk = [UInt8](repeating: 0, count: MLKEM768.decapsulationKeySize)
            tsubasa_mlkem768_keygen_derand(&seed, &ek, &dk)
            self.dkBytes = dk
            self.encapsulationKey = try EncapsulationKey(bytes: Data(ek))
        }

        public init(seed: Data) throws {
            guard seed.count == MLKEM768.seedSize else {
                throw MLKEMError.invalidSeedLength
            }
            var ek = [UInt8](repeating: 0, count: MLKEM768.encapsulationKeySize)
            var dk = [UInt8](repeating: 0, count: MLKEM768.decapsulationKeySize)
            seed.withUnsafeBytes { raw in
                guard let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                tsubasa_mlkem768_keygen_derand(ptr, &ek, &dk)
            }
            self.dkBytes = dk
            self.encapsulationKey = try EncapsulationKey(bytes: Data(ek))
        }

        deinit {
            dkBytes.withUnsafeMutableBytes { raw in
                tsubasa_secure_zero(raw.baseAddress, raw.count)
            }
        }

        /// Expanded FIPS 203 2400-byte decapsulation key (for FIPS 140-3 CAST verification).
        public var expandedBytes: Data {
            Data(dkBytes)
        }

        public func decapsulate(ciphertext ct: Data) throws -> Data {
            guard ct.count == MLKEM768.ciphertextSize else {
                throw MLKEMError.invalidCiphertextLength
            }
            var ss = [UInt8](repeating: 0, count: MLKEM768.sharedKeySize)
            let rc: Int32 = dkBytes.withUnsafeBytes { dkRaw in
                ct.withUnsafeBytes { ctRaw in
                    guard let dkPtr = dkRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          let ctPtr = ctRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                        return -1
                    }
                    return tsubasa_mlkem768_decaps(dkPtr, ctPtr, &ss)
                }
            }
            guard rc == 0 else {
                throw MLKEMError.invalidCiphertextLength
            }
            return Data(ss)
        }
    }

    public static func generateKey() throws -> DecapsulationKey {
        try DecapsulationKey()
    }
}
