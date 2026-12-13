// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Vpn",
    platforms: [.macOS(.v13), .iOS(.v17)],
    products: [.library(name: "Vpn", type: .dynamic, targets: ["Vpn"])],
    dependencies: [],
    targets: [
        .target(
            name: "Vpn",
            linkerSettings: [
                .linkedFramework("NetworkExtension"),
            ]
        ),
    ],
    swiftLanguageModes: [.v5]
)
