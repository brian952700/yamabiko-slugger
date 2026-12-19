// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "TsubasaCore",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "TsubasaCore",
            targets: ["TsubasaCore"]
        ),
    ],
    targets: [
        .target(
            name: "CTsubasaGF",
            path: "Sources/CTsubasaGF",
            publicHeadersPath: "include"
        ),
        .target(
            name: "TsubasaCore",
            dependencies: ["CTsubasaGF"],
            path: "Sources/TsubasaCore"
        ),
        .executableTarget(
            name: "TsubasaVerify",
            dependencies: ["TsubasaCore"],
            path: "Tests/TsubasaVerify"
        ),
        .testTarget(
            name: "TsubasaCoreTests",
            dependencies: ["TsubasaCore"],
            path: "Tests/TsubasaCoreTests"
        ),
    ]
)
