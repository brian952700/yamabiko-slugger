// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "YamabikoMac",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .executable(name: "YamabikoDaemon", targets: ["YamabikoDaemon"]),
        .executable(name: "Yamabiko", targets: ["YamabikoMacApp"]),
    ],
    dependencies: [
        .package(path: "../packages/TsubasaCore"),
        .package(path: "../packages/YamabikoShared"),
    ],
    targets: [
        .executableTarget(
            name: "YamabikoDaemon",
            dependencies: [
                .product(name: "TsubasaCore", package: "TsubasaCore"),
            ],
            path: "Sources/YamabikoDaemon"
        ),
        .executableTarget(
            name: "YamabikoMacApp",
            dependencies: [
                .product(name: "TsubasaCore", package: "TsubasaCore"),
                .product(name: "YamabikoShared", package: "YamabikoShared"),
            ],
            path: "Sources/YamabikoMacApp"
        ),
    ]
)
