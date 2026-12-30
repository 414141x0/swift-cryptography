// swift-tools-version: 6.4

import PackageDescription

let embeddedSettings: [SwiftSetting] = [
    .enableExperimentalFeature("Lifetimes"),
    .enableExperimentalFeature("SafeInteropWrappers"),
    .strictMemorySafety(),
    .enableUpcomingFeature("InternalImportsByDefault"),
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
]

let package = Package(
    name: "swift-cryptography",
    platforms: [.macOS("27.0"), .iOS("27.0"), .tvOS("27.0"), .visionOS("27.0")],
    products: [
        .library(name: "NetTypes", targets: ["NetTypes"]),
        .library(name: "ASN1", targets: ["ASN1"]),
        .library(name: "CryptoCore", targets: ["CryptoCore"]),
        .library(name: "CryptoX509", targets: ["CryptoX509"]),
    ],
    dependencies: [
        .package(url: "https://github.com/414141x0/swift-simd.git", from: "0.6.0"),
    ],
    targets: [
        // Only headers, whose functions are compiled into those that call them.
        .systemLibrary(name: "CTimingSafe", path: "Sources/CTimingSafe/include"),
        .target(
            name: "NetTypes",
            swiftSettings: embeddedSettings
        ),
        .target(
            name: "ASN1",
            dependencies: [
                .product(name: "SIMDKit", package: "swift-simd"),
            ],
            swiftSettings: embeddedSettings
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
            name: "CryptoX509",
            dependencies: [
                "CryptoCore",
                "ASN1",
                "NetTypes",
            ],
            swiftSettings: embeddedSettings
        ),
        .executableTarget(
            name: "CryptoCoreTests",
            dependencies: ["NetTypes", "ASN1", "CryptoCore", "CryptoX509"],
            swiftSettings: embeddedSettings
        ),
        .testTarget(name: "CertificateTests", dependencies: ["ASN1", "CryptoCore", "CryptoX509"], swiftSettings: embeddedSettings),
    ]
)
