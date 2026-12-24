// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Pure Swift RFC 9106 Argon2id + BLAKE2b implementation, bit-for-bit compatible
/// with Go `golang.org/x/crypto/argon2.IDKey` and `tsubasa/crypto.DerivePSK`.
///
/// NOTE: `derivePSK` allocates 64 MiB temporarily and MUST only be called from the
/// Main App process (never inside the 50 MiB iOS NEPacketTunnelProvider extension).
public enum Argon2id {
    public static let pskSize = 32
    private static let pskTime: UInt32 = 3
    private static let pskMemoryKiB: UInt32 = 64 * 1024 // 64 MiB
    private static let pskThreads: UInt32 = 4
    private static let pskSalt: [UInt8] = Array("tsubasa-psk-v1\0\0".utf8)

    /// Matches `tsubasa/crypto.DerivePSK(password)` bit-for-bit.
    public static func derivePSK(password: String) -> Data {
        let raw = idKey(
            password: Array(password.utf8),
            salt: pskSalt,
            time: pskTime,
            memoryKiB: pskMemoryKiB,
            threads: pskThreads,
            keyLength: pskSize
        )
        return Data(raw)
    }

    public static func derivePSKHex(password: String) -> String {
        derivePSK(password: password).map { String(format: "%02x", $0) }.joined()
    }

    /// RFC 9106 Argon2id (version 0x13, type 2).
    public static func idKey(
        password: [UInt8],
        salt: [UInt8],
        time: UInt32,
        memoryKiB: UInt32,
        threads: UInt32,
        keyLength: Int
    ) -> [UInt8] {
        precondition(time >= 1 && threads >= 1 && keyLength >= 4)
        let lanes = Int(threads)
        let syncPoints = 4
        var mPrime = Int(memoryKiB)
        if mPrime < 8 * lanes {
            mPrime = 8 * lanes
        }
        let segLen = mPrime / (lanes * syncPoints)
        let laneLen = segLen * syncPoints
        let totalBlocks = laneLen * lanes

        // H0 = BLAKE2b-512(p || T || m || t || v || y || len(P) || P || len(S) || S || len(K) || len(X))
        var h0Input = [UInt8]()
        h0Input.reserveCapacity(40 + password.count + salt.count)
        appendLE32(&h0Input, UInt32(lanes))
        appendLE32(&h0Input, UInt32(keyLength))
        appendLE32(&h0Input, memoryKiB)
        appendLE32(&h0Input, time)
        appendLE32(&h0Input, 0x13) // Argon2 version 1.3
        appendLE32(&h0Input, 2)    // Argon2id
        appendLE32(&h0Input, UInt32(password.count))
        h0Input.append(contentsOf: password)
        appendLE32(&h0Input, UInt32(salt.count))
        h0Input.append(contentsOf: salt)
        appendLE32(&h0Input, 0)    // secret len = 0
        appendLE32(&h0Input, 0)    // associated data len = 0
        let h0 = Blake2b.hash(h0Input, outLen: 64)

        // Flat contiguous memory: totalBlocks * 128 UInt64 words (= totalBlocks * 1024 bytes).
        let wordsPerBlock = 128
        let mem = UnsafeMutablePointer<UInt64>.allocate(capacity: totalBlocks * wordsPerBlock)
        defer {
            mem.initialize(repeating: 0, count: totalBlocks * wordsPerBlock)
            mem.deallocate()
        }

        // Initialize first two blocks in each lane: B[i][0], B[i][1]
        for lane in 0..<lanes {
            for idx in 0..<2 {
                var seed = [UInt8]()
                seed.reserveCapacity(72)
                seed.append(contentsOf: h0)
                appendLE32(&seed, UInt32(idx))
                appendLE32(&seed, UInt32(lane))
                let blockBytes = blake2bLong(seed, outLen: 1024)
                let dst = mem.advanced(by: (lane * laneLen + idx) * wordsPerBlock)
                blockBytes.withUnsafeBytes { raw in
                    let src = raw.bindMemory(to: UInt64.self)
                    for w in 0..<wordsPerBlock {
                        dst[w] = UInt64(littleEndian: src[w])
                    }
                }
            }
        }

        let memAddr = Int(bitPattern: mem)

        for pass in 0..<Int(time) {
            for slice in 0..<syncPoints {
                DispatchQueue.concurrentPerform(iterations: lanes) { lane in
                    let basePtr = UnsafeMutablePointer<UInt64>(bitPattern: memAddr)!
                    fillSegment(
                        mem: basePtr,
                        pass: pass,
                        lane: lane,
                        slice: slice,
                        lanes: lanes,
                        laneLen: laneLen,
                        segLen: segLen,
                        totalBlocks: totalBlocks,
                        time: Int(time)
                    )
                }
            }
        }

        // Final block = XOR of last block of each lane
        var finalBlock = [UInt64](repeating: 0, count: wordsPerBlock)
        for lane in 0..<lanes {
            let src = mem.advanced(by: (lane * laneLen + laneLen - 1) * wordsPerBlock)
            for w in 0..<wordsPerBlock {
                finalBlock[w] ^= src[w]
            }
        }

        var finalBytes = [UInt8](repeating: 0, count: 1024)
        for w in 0..<wordsPerBlock {
            let v = finalBlock[w]
            let off = w * 8
            finalBytes[off]     = UInt8(truncatingIfNeeded: v)
            finalBytes[off + 1] = UInt8(truncatingIfNeeded: v >> 8)
            finalBytes[off + 2] = UInt8(truncatingIfNeeded: v >> 16)
            finalBytes[off + 3] = UInt8(truncatingIfNeeded: v >> 24)
            finalBytes[off + 4] = UInt8(truncatingIfNeeded: v >> 32)
            finalBytes[off + 5] = UInt8(truncatingIfNeeded: v >> 40)
            finalBytes[off + 6] = UInt8(truncatingIfNeeded: v >> 48)
            finalBytes[off + 7] = UInt8(truncatingIfNeeded: v >> 56)
        }
        return blake2bLong(finalBytes, outLen: keyLength)
    }

    // MARK: - Segment Filling

    @inline(__always)
    private static func fillSegment(
        mem: UnsafeMutablePointer<UInt64>,
        pass: Int,
        lane: Int,
        slice: Int,
        lanes: Int,
        laneLen: Int,
        segLen: Int,
        totalBlocks: Int,
        time: Int
    ) {
        let wordsPerBlock = 128
        let dataIndependent = (pass == 0 && slice < 2) // Argon2id: Argon2i for pass 0 slices 0 & 1

        var addrInput = [UInt64](repeating: 0, count: wordsPerBlock)
        var addrBlock = [UInt64](repeating: 0, count: wordsPerBlock)
        var zeroBlock = [UInt64](repeating: 0, count: wordsPerBlock)
        var rScratch = [UInt64](repeating: 0, count: wordsPerBlock)
        var tmpScratch = [UInt64](repeating: 0, count: wordsPerBlock)

        if dataIndependent {
            addrInput[0] = UInt64(pass)
            addrInput[1] = UInt64(lane)
            addrInput[2] = UInt64(slice)
            addrInput[3] = UInt64(totalBlocks)
            addrInput[4] = UInt64(time)
            addrInput[5] = 2 // Argon2id
        }

        let startIdx = (pass == 0 && slice == 0) ? 2 : 0
        var curOffset = lane * laneLen + slice * segLen + startIdx
        var prevOffset = (curOffset % laneLen == 0) ? (curOffset + laneLen - 1) : (curOffset - 1)

        if dataIndependent && startIdx == 2 {
            // Generate the first address block (counter = 1) before index 2.
            addrInput[6] = 1
            compressInto(&tmpScratch, &zeroBlock, &addrInput, &rScratch)
            compressInto(&addrBlock, &zeroBlock, &tmpScratch, &rScratch)
        }

        for idx in startIdx..<segLen {
            let j1: UInt32
            let j2: UInt32
            if dataIndependent {
                let slot = idx % wordsPerBlock
                if slot == 0 {
                    addrInput[6] &+= 1
                    compressInto(&tmpScratch, &zeroBlock, &addrInput, &rScratch)
                    compressInto(&addrBlock, &zeroBlock, &tmpScratch, &rScratch)
                }
                let pseudo = addrBlock[slot]
                j1 = UInt32(truncatingIfNeeded: pseudo)
                j2 = UInt32(truncatingIfNeeded: pseudo >> 32)
            } else {
                let pseudo = mem[prevOffset * wordsPerBlock]
                j1 = UInt32(truncatingIfNeeded: pseudo)
                j2 = UInt32(truncatingIfNeeded: pseudo >> 32)
            }

            var refLane = Int(j2) % lanes
            if pass == 0 && slice == 0 {
                refLane = lane
            }

            let sameLane = (refLane == lane)
            let refAreaSize: Int
            if pass == 0 {
                if slice == 0 {
                    refAreaSize = idx - 1
                } else if sameLane {
                    refAreaSize = slice * segLen + idx - 1
                } else {
                    refAreaSize = slice * segLen + (idx == 0 ? -1 : 0)
                }
            } else {
                if sameLane {
                    refAreaSize = laneLen - segLen + idx - 1
                } else {
                    refAreaSize = laneLen - segLen + (idx == 0 ? -1 : 0)
                }
            }

            var relPos = UInt64(j1)
            relPos = (relPos &* relPos) >> 32
            relPos = UInt64(refAreaSize) &- 1 &- ((UInt64(refAreaSize) &* relPos) >> 32)

            let startPos: Int
            if pass != 0 {
                startPos = (slice == 3) ? 0 : (slice + 1) * segLen
            } else {
                startPos = 0
            }
            let refIndex = (startPos + Int(relPos)) % laneLen
            let refOffset = refLane * laneLen + refIndex

            let prevPtr = mem.advanced(by: prevOffset * wordsPerBlock)
            let refPtr = mem.advanced(by: refOffset * wordsPerBlock)
            let curPtr = mem.advanced(by: curOffset * wordsPerBlock)

            if pass == 0 {
                compressRaw(dst: curPtr, x: prevPtr, y: refPtr, r: &rScratch, xorWithDst: false)
            } else {
                compressRaw(dst: curPtr, x: prevPtr, y: refPtr, r: &rScratch, xorWithDst: true)
            }

            prevOffset = curOffset
            curOffset += 1
        }
    }

    @inline(__always)
    private static func compressInto(
        _ dst: inout [UInt64],
        _ x: inout [UInt64],
        _ y: inout [UInt64],
        _ r: inout [UInt64]
    ) {
        dst.withUnsafeMutableBufferPointer { dp in
            x.withUnsafeBufferPointer { xp in
                y.withUnsafeBufferPointer { yp in
                    compressRaw(dst: dp.baseAddress!, x: xp.baseAddress!, y: yp.baseAddress!, r: &r, xorWithDst: false)
                }
            }
        }
    }

    @inline(__always)
    private static func compressRaw(
        dst: UnsafeMutablePointer<UInt64>,
        x: UnsafePointer<UInt64>,
        y: UnsafePointer<UInt64>,
        r: inout [UInt64],
        xorWithDst: Bool
    ) {
        r.withUnsafeMutableBufferPointer { rp in
            let z = rp.baseAddress!
            for i in 0..<128 {
                z[i] = x[i] ^ y[i]
            }
            // Save R in dst (or xor with dst) before mutating z -> Z
            if xorWithDst {
                for i in 0..<128 {
                    dst[i] ^= z[i]
                }
            } else {
                for i in 0..<128 {
                    dst[i] = z[i]
                }
            }

            // Row-wise P (8 rows of 16 words)
            for row in 0..<8 {
                let b = row * 16
                permute16(
                    &z[b + 0], &z[b + 1], &z[b + 2], &z[b + 3],
                    &z[b + 4], &z[b + 5], &z[b + 6], &z[b + 7],
                    &z[b + 8], &z[b + 9], &z[b + 10], &z[b + 11],
                    &z[b + 12], &z[b + 13], &z[b + 14], &z[b + 15]
                )
            }

            // Column-wise P (8 pairs of columns)
            for col in 0..<8 {
                let c = col * 2
                permute16(
                    &z[c + 0], &z[c + 1], &z[c + 16], &z[c + 17],
                    &z[c + 32], &z[c + 33], &z[c + 48], &z[c + 49],
                    &z[c + 64], &z[c + 65], &z[c + 80], &z[c + 81],
                    &z[c + 96], &z[c + 97], &z[c + 112], &z[c + 113]
                )
            }

            for i in 0..<128 {
                dst[i] ^= z[i]
            }
        }
    }

    @inline(__always)
    private static func rotr64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x >> n) | (x << (64 &- n))
    }

    @inline(__always)
    private static func blamkaG(_ a: inout UInt64, _ b: inout UInt64, _ c: inout UInt64, _ d: inout UInt64) {
        let aLo = a & 0xFFFF_FFFF
        let bLo = b & 0xFFFF_FFFF
        a = a &+ b &+ 2 &* aLo &* bLo
        d = rotr64(d ^ a, 32)

        let cLo = c & 0xFFFF_FFFF
        let dLo = d & 0xFFFF_FFFF
        c = c &+ d &+ 2 &* cLo &* dLo
        b = rotr64(b ^ c, 24)

        let aLo2 = a & 0xFFFF_FFFF
        let bLo2 = b & 0xFFFF_FFFF
        a = a &+ b &+ 2 &* aLo2 &* bLo2
        d = rotr64(d ^ a, 16)

        let cLo2 = c & 0xFFFF_FFFF
        let dLo2 = d & 0xFFFF_FFFF
        c = c &+ d &+ 2 &* cLo2 &* dLo2
        b = rotr64(b ^ c, 63)
    }

    @inline(__always)
    private static func permute16(
        _ v0: inout UInt64, _ v1: inout UInt64, _ v2: inout UInt64, _ v3: inout UInt64,
        _ v4: inout UInt64, _ v5: inout UInt64, _ v6: inout UInt64, _ v7: inout UInt64,
        _ v8: inout UInt64, _ v9: inout UInt64, _ v10: inout UInt64, _ v11: inout UInt64,
        _ v12: inout UInt64, _ v13: inout UInt64, _ v14: inout UInt64, _ v15: inout UInt64
    ) {
        blamkaG(&v0, &v4, &v8, &v12)
        blamkaG(&v1, &v5, &v9, &v13)
        blamkaG(&v2, &v6, &v10, &v14)
        blamkaG(&v3, &v7, &v11, &v15)
        blamkaG(&v0, &v5, &v10, &v15)
        blamkaG(&v1, &v6, &v11, &v12)
        blamkaG(&v2, &v7, &v8, &v13)
        blamkaG(&v3, &v4, &v9, &v14)
    }

    // MARK: - H' (Variable-Length BLAKE2b)

    private static func blake2bLong(_ input: [UInt8], outLen: Int) -> [UInt8] {
        var prefixed = [UInt8]()
        prefixed.reserveCapacity(4 + input.count)
        appendLE32(&prefixed, UInt32(outLen))
        prefixed.append(contentsOf: input)

        if outLen <= 64 {
            return Blake2b.hash(prefixed, outLen: outLen)
        }

        var out = [UInt8]()
        out.reserveCapacity(outLen)
        var v = Blake2b.hash(prefixed, outLen: 64)
        out.append(contentsOf: v[0..<32])

        var remaining = outLen - 32
        while remaining > 64 {
            v = Blake2b.hash(v, outLen: 64)
            out.append(contentsOf: v[0..<32])
            remaining -= 32
        }
        let last = Blake2b.hash(v, outLen: remaining)
        out.append(contentsOf: last)
        return out
    }

    @inline(__always)
    private static func appendLE32(_ dst: inout [UInt8], _ v: UInt32) {
        dst.append(UInt8(truncatingIfNeeded: v))
        dst.append(UInt8(truncatingIfNeeded: v >> 8))
        dst.append(UInt8(truncatingIfNeeded: v >> 16))
        dst.append(UInt8(truncatingIfNeeded: v >> 24))
    }
}

// MARK: - RFC 7693 BLAKE2b (Unkeyed, 1..64 byte digest)

enum Blake2b {
    private static let iv: [UInt64] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ]

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ]

    static func hash(_ data: [UInt8], outLen: Int) -> [UInt8] {
        precondition(outLen >= 1 && outLen <= 64)
        var h = iv
        h[0] ^= 0x0101_0000 ^ UInt64(outLen)

        var offset = 0
        var t0: UInt64 = 0
        var t1: UInt64 = 0
        var block = [UInt8](repeating: 0, count: 128)

        while data.count - offset > 128 {
            t0 &+= 128
            if t0 < 128 { t1 &+= 1 }
            compress(&h, data, offset: offset, t0: t0, t1: t1, last: false)
            offset += 128
        }

        let rem = data.count - offset
        t0 &+= UInt64(rem)
        if t0 < UInt64(rem) { t1 &+= 1 }
        for i in 0..<rem {
            block[i] = data[offset + i]
        }
        compress(&h, block, offset: 0, t0: t0, t1: t1, last: true)

        var out = [UInt8](repeating: 0, count: outLen)
        for i in 0..<outLen {
            out[i] = UInt8(truncatingIfNeeded: h[i >> 3] >> UInt64((i & 7) * 8))
        }
        return out
    }

    @inline(__always)
    private static func rotr64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x >> n) | (x << (64 &- n))
    }

    @inline(__always)
    private static func mixG(_ v: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
        v[a] = v[a] &+ v[b] &+ x
        v[d] = rotr64(v[d] ^ v[a], 32)
        v[c] = v[c] &+ v[d]
        v[b] = rotr64(v[b] ^ v[c], 24)
        v[a] = v[a] &+ v[b] &+ y
        v[d] = rotr64(v[d] ^ v[a], 16)
        v[c] = v[c] &+ v[d]
        v[b] = rotr64(v[b] ^ v[c], 63)
    }

    private static func compress(
        _ h: inout [UInt64],
        _ src: [UInt8],
        offset: Int,
        t0: UInt64,
        t1: UInt64,
        last: Bool
    ) {
        var m = [UInt64](repeating: 0, count: 16)
        for i in 0..<16 {
            let b = offset + i * 8
            var word = UInt64(src[b])
            word |= UInt64(src[b + 1]) << 8
            word |= UInt64(src[b + 2]) << 16
            word |= UInt64(src[b + 3]) << 24
            word |= UInt64(src[b + 4]) << 32
            word |= UInt64(src[b + 5]) << 40
            word |= UInt64(src[b + 6]) << 48
            word |= UInt64(src[b + 7]) << 56
            m[i] = word
        }

        var v = [UInt64](repeating: 0, count: 16)
        for i in 0..<8 {
            v[i] = h[i]
            v[i + 8] = iv[i]
        }
        v[12] ^= t0
        v[13] ^= t1
        if last {
            v[14] = ~v[14]
        }

        for r in 0..<12 {
            let s = sigma[r]
            mixG(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            mixG(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            mixG(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            mixG(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            mixG(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            mixG(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            mixG(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            mixG(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for i in 0..<8 {
            h[i] ^= v[i] ^ v[i + 8]
        }
    }
}
