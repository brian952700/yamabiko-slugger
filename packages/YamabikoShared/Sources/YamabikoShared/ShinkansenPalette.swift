import SwiftUI

/// Official JR East Shinkansen line color palettes shared by Yamabiko iOS & macOS.
public struct ShinkansenLine: Identifiable, Equatable, Sendable {
    public let id: Int
    public let name: String
    public let kana: String
    public let lightHex: UInt32
    public let darkHex: UInt32

    public static let all: [ShinkansenLine] = [
        ShinkansenLine(id: 0, name: "Yamabiko", kana: "やまびこ", lightHex: 0x008803, darkHex: 0x30D158),
        ShinkansenLine(id: 1, name: "Tsubasa",  kana: "つばさ",   lightHex: 0x6A3D9A, darkHex: 0xBF5AF2),
        ShinkansenLine(id: 2, name: "Hayabusa", kana: "はやぶさ", lightHex: 0x00866B, darkHex: 0x40C8E0),
        ShinkansenLine(id: 3, name: "Komachi",  kana: "こまち",   lightHex: 0xC8102E, darkHex: 0xFF375F),
        ShinkansenLine(id: 4, name: "Kagayaki", kana: "かがやき", lightHex: 0x0071E3, darkHex: 0x0A84FF),
        ShinkansenLine(id: 5, name: "Toki",     kana: "とき",     lightHex: 0xD9457A, darkHex: 0xFF6482),
    ]

    public static func line(at index: Int) -> ShinkansenLine {
        guard index >= 0 && index < all.count else { return all[0] }
        return all[index]
    }

    public func accentColor(for scheme: ColorScheme) -> Color {
        Color(hex: scheme == .dark ? darkHex : lightHex)
    }

    public var lightColor: Color { Color(hex: lightHex) }
}

public extension Color {
    init(hex: UInt32, alpha: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: alpha)
    }
}
