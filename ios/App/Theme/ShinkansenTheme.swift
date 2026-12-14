import SwiftUI
import YamabikoShared

// MARK: - Authentic iOS 26/27 Liquid Glass Controls (Navigation/Action Layer ONLY)

extension View {
    /// Applies authentic Apple iOS 26+ Liquid Glass (`glassEffect`) to floating controls,
    /// with a clean translucent material fallback on iOS 17–25.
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

    /// Clean opaque grouped content card surface following Apple iOS 26/27 HIG.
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
