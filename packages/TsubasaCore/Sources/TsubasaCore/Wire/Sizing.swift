// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

public enum SizingError: Error, LocalizedError {
    case maxWireTooLarge(Int)
    case maxWireTooSmall(maxWire: Int, overhead: Int, fragHdr: Int)
    case windowSwallowsAll(lo: Int, hi: Int, maxWire: Int)
    case negativeAppLength(Int)
    case padUpImpossible(lo: Int, hi: Int, maxWire: Int)
    case noLegalChunkSize(target: Int, overhead: Int, fragHdr: Int)

    public var errorDescription: String? {
        switch self {
        case .maxWireTooLarge(let m): return "sizing: MaxWire \(m) exceeds max IPv4 UDP payload"
        case .maxWireTooSmall(let m, let o, let f): return "sizing: MaxWire \(m) too small for overhead \(o) + fragHdr \(f)"
        case .windowSwallowsAll(let lo, let hi, let m): return "sizing: window [\(lo),\(hi)] swallows every legal size up to \(m)"
        case .negativeAppLength(let n): return "sizing: negative app length \(n)"
        case .padUpImpossible(let lo, let hi, let m): return "sizing: pad-up impossible, window [\(lo),\(hi)] reaches MaxWire \(m)"
        case .noLegalChunkSize(let t, let o, let f): return "sizing: no legal chunk size (target=\(t) overhead=\(o) fragHdr=\(f))"
        }
    }
}

public enum SizingPolicy: Int, Sendable {
    case auto = 0
    case padUp = 1
    case split = 2
}

public struct DropWindow: Equatable, Sendable {
    public var lo: Int
    public var hi: Int

    public init(lo: Int = 0, hi: Int = 0) {
        self.lo = lo
        self.hi = hi
    }

    public var isActive: Bool { hi >= lo && hi > 0 }
}

public struct SizingChunk: Equatable, Sendable {
    public let offset: Int
    public let length: Int
    public let isFrag: Bool
    public let padTo: Int
}

public struct SizingParams: Equatable, Sendable {
    public static let maxUDPPayload = 65507

    public var overhead: Int
    public var dataHdr: Int
    public var fragHdr: Int
    public var maxWire: Int
    public var win: DropWindow
    public var policy: SizingPolicy

    public init(
        overhead: Int,
        dataHdr: Int,
        fragHdr: Int,
        maxWire: Int,
        win: DropWindow = DropWindow(),
        policy: SizingPolicy = .auto
    ) {
        self.overhead = overhead
        self.dataHdr = dataHdr
        self.fragHdr = fragHdr
        self.maxWire = maxWire
        self.win = win
        self.policy = policy
    }

    public func wireLength(forPlaintext plaintext: Int) -> Int { overhead + plaintext }

    public func inWindow(_ wire: Int) -> Bool {
        win.isActive && wire >= win.lo && wire <= win.hi
    }

    public func validate() throws {
        if maxWire > Self.maxUDPPayload {
            throw SizingError.maxWireTooLarge(maxWire)
        }
        if maxWire <= overhead + fragHdr {
            throw SizingError.maxWireTooSmall(maxWire: maxWire, overhead: overhead, fragHdr: fragHdr)
        }
        if win.isActive && win.lo <= overhead + fragHdr && win.hi >= maxWire {
            throw SizingError.windowSwallowsAll(lo: win.lo, hi: win.hi, maxWire: maxWire)
        }
    }

    public func plan(appLength app: Int) throws -> [SizingChunk] {
        if app < 0 {
            throw SizingError.negativeAppLength(app)
        }
        let plain = dataHdr + app
        let wire = wireLength(forPlaintext: plain)
        if wire <= maxWire && !inWindow(wire) {
            return [SizingChunk(offset: 0, length: app, isFrag: false, padTo: plain)]
        }

        let padTargetWire = win.hi + 1
        let canPadUp = win.isActive && padTargetWire <= maxWire

        if inWindow(wire) && wire <= maxWire {
            switch policy {
            case .split:
                return try split(appLength: app)
            case .padUp:
                guard canPadUp else {
                    throw SizingError.padUpImpossible(lo: win.lo, hi: win.hi, maxWire: maxWire)
                }
                let padPlain = max(plain, padTargetWire - overhead)
                return [SizingChunk(offset: 0, length: app, isFrag: false, padTo: padPlain)]
            case .auto:
                if canPadUp {
                    let padPlain = max(plain, padTargetWire - overhead)
                    return [SizingChunk(offset: 0, length: app, isFrag: false, padTo: padPlain)]
                }
                return try split(appLength: app)
            }
        }

        return try split(appLength: app)
    }

    private func split(appLength app: Int) throws -> [SizingChunk] {
        let target: Int
        if win.isActive && win.hi < maxWire {
            target = maxWire
        } else if win.isActive {
            target = win.lo - 1
        } else {
            target = maxWire
        }
        let perChunk = target - overhead - fragHdr
        if perChunk <= 0 {
            throw SizingError.noLegalChunkSize(target: target, overhead: overhead, fragHdr: fragHdr)
        }

        var chunks: [SizingChunk] = []
        var off = 0
        while off < app {
            let n = min(perChunk, app - off)
            let plain = fragHdr + n
            chunks.append(SizingChunk(offset: off, length: n, isFrag: true, padTo: fragPadTo(plain)))
            off += perChunk
        }
        if chunks.isEmpty {
            chunks.append(SizingChunk(offset: 0, length: 0, isFrag: true, padTo: fragPadTo(fragHdr)))
        }
        return chunks
    }

    private func fragPadTo(_ plain: Int) -> Int {
        if inWindow(wireLength(forPlaintext: plain)) && win.hi + 1 <= maxWire {
            let up = (win.hi + 1) - overhead
            if up > plain {
                return up
            }
        }
        return plain
    }
}
