// swift-tools-version: 6.2
// swift-cryptography — Pure Embedded Swift Cryptography, ASN.1, NetTypes & PKI Library
// Zero external dependencies beyond our own `swift-simd`.
// Layered into:
//   - NetTypes   (zero-dependency IPv4Address, IPv6Address, IPAddress, Port, ByteOrder)
//   - ASN1       (zero-allocation bidirectional DERCursor/DERWriter, OIDs, Time, SIMD Base64 & PEM)
//   - CryptoCore (ARMv8 HW AES-GCM/SHA256/SHA512 + NEON ChaCha20 + 4-limb P256/X25519/Ed25519/RSA/ML-KEM-768)
//   - CryptoX509 (single-buffer X.509 v3 certificates, CertificateTrustPolicy, SIMD X509TrustStore)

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
        .library(name: "NetTypes", targets: ["NetTypes"]),
        .library(name: "ASN1", targets: ["ASN1"]),
        .library(name: "CryptoCore", targets: ["CryptoCore"]),
        .library(name: "CryptoX509", targets: ["CryptoX509"]),
        .executable(name: "CryptoCoreTests", targets: ["CryptoCoreTests"]),
    ],
    dependencies: [
        useLocalDeps
            ? .package(path: "../swift-simd")
            : .package(url: "https://github.com/414141x0/swift-simd.git", branch: "main"),
    ],
    targets: [
        .target(
            name: "CTimingSafe",
            path: "Sources/CTimingSafe",
            publicHeadersPath: "include"
        ),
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
    ]
)
