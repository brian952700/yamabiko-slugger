import Cocoa

let args = CommandLine.arguments
guard args.count >= 3 else {
    fputs("Usage: make_icon <mark.png> <out_1024.png>\n", stderr)
    exit(1)
}
let markPath = args[1]
let outPath = args[2]

guard let markImg = NSImage(contentsOfFile: markPath) else {
    fputs("Failed to load mark image: \(markPath)\n", stderr)
    exit(1)
}

let size = 1024
let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil,
    pixelsWide: size,
    pixelsHigh: size,
    bitsPerSample: 8,
    samplesPerPixel: 4,
    hasAlpha: true,
    isPlanar: false,
    colorSpaceName: .deviceRGB,
    bytesPerRow: 0,
    bitsPerPixel: 0
)!
rep.size = NSSize(width: size, height: size)

NSGraphicsContext.saveGraphicsState()
let ctx = NSGraphicsContext(bitmapImageRep: rep)!
NSGraphicsContext.current = ctx
ctx.imageInterpolation = .high

// macOS Big Sur+ icon inset (~100px margin around 824x824 squircle)
let inset: CGFloat = 100
let rect = NSRect(x: inset, y: inset, width: CGFloat(size) - inset * 2, height: CGFloat(size) - inset * 2)
let radius: CGFloat = 185
let bgPath = NSBezierPath(roundedRect: rect, xRadius: radius, yRadius: radius)

// Subtle soft shadow
let shadow = NSShadow()
shadow.shadowColor = NSColor(calibratedWhite: 0.0, alpha: 0.24)
shadow.shadowOffset = NSSize(width: 0, height: -14)
shadow.shadowBlurRadius = 28
shadow.set()
NSColor.white.setFill()
bgPath.fill()

// Clear shadow and draw crisp gradient background inside squircle
NSShadow().set()
ctx.saveGraphicsState()
bgPath.addClip()
let grad = NSGradient(
    starting: NSColor(calibratedRed: 0.96, green: 0.99, blue: 0.96, alpha: 1.0),
    ending: NSColor(calibratedRed: 1.0, green: 1.0, blue: 1.0, alpha: 1.0)
)!
grad.draw(in: rect, angle: 90)

// Bottom Shinkansen Yamabiko green stripe
NSColor(calibratedRed: 0.0, green: 0.533, blue: 0.012, alpha: 1.0).setFill()
NSRect(x: rect.minX, y: rect.minY, width: rect.width, height: 64).fill()

// Draw centered official mark.png cleanly above the stripe
let srcSize = markImg.size
let maxW: CGFloat = 460
let maxH: CGFloat = 520
let scale = min(maxW / srcSize.width, maxH / srcSize.height)
let drawW = srcSize.width * scale
let drawH = srcSize.height * scale
let drawRect = NSRect(
    x: rect.midX - drawW / 2,
    y: rect.minY + 64 + (rect.height - 64 - drawH) / 2,
    width: drawW,
    height: drawH
)
markImg.draw(in: drawRect, from: .zero, operation: .sourceOver, fraction: 1.0)

// Subtle border ring
NSColor(calibratedRed: 0.0, green: 0.533, blue: 0.012, alpha: 0.16).setStroke()
bgPath.lineWidth = 6
bgPath.stroke()
ctx.restoreGraphicsState()

NSGraphicsContext.restoreGraphicsState()

guard let pngData = rep.representation(using: .png, properties: [:]) else {
    fputs("Failed to encode PNG\n", stderr)
    exit(1)
}
try pngData.write(to: URL(fileURLWithPath: outPath))
print("Generated icon PNG: \(outPath)")
