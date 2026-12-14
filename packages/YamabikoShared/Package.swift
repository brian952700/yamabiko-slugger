// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "YamabikoShared",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "YamabikoShared",
            targets: ["YamabikoShared"]
        ),
    ],
    dependencies: [
        .package(path: "../TsubasaCore"),
    ],
    targets: [
        .target(
            name: "YamabikoShared",
            dependencies: ["TsubasaCore"],
            path: "Sources/YamabikoShared"
        ),
    ]
)
