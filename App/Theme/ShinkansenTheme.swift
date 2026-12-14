import SwiftUI

/// Official JR East Shinkansen line color palettes matching Yamabiko macOS & iOS.
struct ShinkansenLine: Identifiable, Equatable {
    let id: Int
    let name: String
    let kana: String
    let lightHex: UInt32
    let darkHex: UInt32

    static let all: [ShinkansenLine] = [
        ShinkansenLine(id: 0, name: "Yamabiko", kana: "やまびこ", lightHex: 0x008803, darkHex: 0x30D158),
        ShinkansenLine(id: 1, name: "Tsubasa",  kana: "つばさ",   lightHex: 0x6A3D9A, darkHex: 0xBF5AF2),
        ShinkansenLine(id: 2, name: "Hayabusa", kana: "はやぶさ", lightHex: 0x00866B, darkHex: 0x40C8E0),
        ShinkansenLine(id: 3, name: "Komachi",  kana: "こまち",   lightHex: 0xC8102E, darkHex: 0xFF375F),
        ShinkansenLine(id: 4, name: "Kagayaki", kana: "かがやき", lightHex: 0x0071E3, darkHex: 0x0A84FF),
        ShinkansenLine(id: 5, name: "Toki",     kana: "とき",     lightHex: 0xD9457A, darkHex: 0xFF6482),
    ]

    static func line(at index: Int) -> ShinkansenLine {
        guard index >= 0 && index < all.count else { return all[0] }
        return all[index]
    }

    func accentColor(for scheme: ColorScheme) -> Color {
        Color(hex: scheme == .dark ? darkHex : lightHex)
    }

    var lightColor: Color { Color(hex: lightHex) }
}

extension Color {
    init(hex: UInt32, alpha: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: alpha)
    }
}

// MARK: - Authentic iOS 26/27 Liquid Glass Controls (Navigation/Action Layer ONLY)

extension View {
    /// Applies authentic Apple iOS 26+ Liquid Glass (`glassEffect`) to floating controls,
    /// with a clean translucent material fallback on iOS 17–25.
    /// Per Apple HIG, NEVER apply this to content cards or scrolling lists.
    @ViewBuilder
    func yamabikoGlassCapsule(tint: Color? = nil, interactive: Bool = true) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            if let tint {
                self.glassEffect(
                    interactive ? .regular.tint(tint).interactive() : .regular.tint(tint),
                    in: Capsule()
                )
            } else {
                self.glassEffect(
                    interactive ? .regular.interactive() : .regular,
                    in: Capsule()
                )
            }
        } else {
            self
                .background(.ultraThinMaterial, in: Capsule())
                .overlay(Capsule().strokeBorder(.white.opacity(0.22), lineWidth: 0.5))
        }
        #else
        self
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(Capsule().strokeBorder(.white.opacity(0.22), lineWidth: 0.5))
        #endif
    }

    /// Clean opaque grouped content card surface following Apple iOS 26/27 HIG
    /// (content layer stays crisp & opaque beneath the floating Liquid Glass chrome).
    func yamabikoContentCard(cornerRadius: CGFloat = 20) -> some View {
        self
            .padding(16)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(Color(uiColor: .secondarySystemGroupedBackground))
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(Color(uiColor: .separator).opacity(0.25), lineWidth: 0.5)
            )
    }
}
