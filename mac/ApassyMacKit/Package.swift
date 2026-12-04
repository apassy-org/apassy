// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ApassyMacKit",
    platforms: [.macOS("26.0")],
    products: [.library(name: "ApassyMacKit", targets: ["ApassyMacKit"])],
    targets: [
        .target(
            name: "ApassyMacKit",
            path: ".",
            exclude: ["Package.swift", "Tests"],
            resources: [.process("Sources/ApassyMacKit/Assets.xcassets"), .copy("LICENSE-lucide")]
        ),
        .testTarget(name: "ApassyMacKitTests", dependencies: ["ApassyMacKit"])
    ]
)
