// swift-tools-version: 6.2
// swift-cryptography — Pure Embedded Swift Cryptography Library
// Constant-time, Apple Silicon DIT-aware, SIMD-accelerated, zero Apple frameworks, zero unsafe.
// Optional non-embedded BoringSSL backend wired directly from GitHub (`apple/swift-crypto`).

import Foundation
import PackageDescription

let useLocalDeps = ProcessInfo.processInfo.environment["USE_LOCAL_DEPS"] != nil

let embeddedSettings: [SwiftSetting] = [
    .enableExperimentalFeature("Lifetimes"),
    .enableExperimentalFeature("SafeInteropWrappers"),
    .strictMemorySafety(),
    .enableUpcomingFeature("InternalImportsByDefault"),
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
]

let package = Package(
    name: "swift-cryptography",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .library(name: "CryptoCore", targets: ["CryptoCore"]),
        .library(name: "CryptoBoringSSL", targets: ["CryptoBoringSSL"]),
        .executable(name: "CryptoCoreTests", targets: ["CryptoCoreTests"]),
    ],
    dependencies: [
        useLocalDeps
            ? .package(path: "../swift-simd")
            : .package(url: "https://github.com/414141x0/swift-simd.git", branch: "main"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.10.0"),
    ],
    targets: [
        .target(
            name: "CTimingSafe",
            path: "Sources/CTimingSafe",
            publicHeadersPath: "include"
        ),
        .target(
            name: "CryptoCore",
            dependencies: [
                "CTimingSafe",
                .product(name: "SIMDKit", package: "swift-simd"),
            ],
            swiftSettings: embeddedSettings
        ),
        .target(
            name: "CryptoBoringSSL",
            dependencies: [
                "CryptoCore",
                .product(name: "Crypto", package: "swift-crypto"),
            ]
        ),
        .executableTarget(
            name: "CryptoCoreTests",
            dependencies: ["CryptoCore"],
            swiftSettings: embeddedSettings
        ),
    ]
)
