#!/bin/zsh
# Pure Embedded Swift build & official RFC/NIST + X.509 PKI test vector runner for swift-cryptography (macOS + iOS arm64).
set -euo pipefail

root=${0:A:h:h}
simd_root="${SWIFT_SIMD_ROOT:-$root/../swift-simd}"
TC="${SWIFT_TOOLCHAIN:-$HOME/Library/Developer/Toolchains/swift-DEVELOPMENT-SNAPSHOT-2026-08-21-a.xctoolchain/usr}"
ld="/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/ld"
mac_sdk="/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
ios_sdk="/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk"

out="$root/.build/embedded"
mkdir -p "$out/macos" "$out/ios"

common=(
    -O -wmo -swift-version 6
    -enable-experimental-feature Embedded
    -enable-experimental-feature Lifetimes
    -enable-experimental-feature SafeInteropWrappers
    -strict-memory-safety
    -warnings-as-errors
    -Xfrontend -sil-verify-none
    -enable-upcoming-feature InternalImportsByDefault
    -enable-upcoming-feature NonisolatedNonsendingByDefault
    -I "$root/Sources/CTimingSafe/include"
)

print "=== Building SIMDKit (macos Embedded Swift) ==="
"$TC/bin/swiftc" "${common[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" -parse-as-library \
    -module-name SIMDKit -emit-module -emit-module-path "$out/macos/SIMDKit.swiftmodule" \
    -emit-object -o "$out/macos/SIMDKit.o" "$simd_root"/Sources/SIMDKit/*.swift

print "=== Building CryptoCore (macos Embedded Swift) ==="
"$TC/bin/swiftc" "${common[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" -I "$out/macos" -parse-as-library \
    -module-name CryptoCore -emit-module -emit-module-path "$out/macos/CryptoCore.swiftmodule" \
    -emit-object -o "$out/macos/CryptoCore.o" "$root"/Sources/CryptoCore/*.swift
print "CryptoCore (macos): ok ($(stat -f %z "$out/macos/CryptoCore.o") bytes)"

print "=== Building CryptoX509 (macos Embedded Swift) ==="
"$TC/bin/swiftc" "${common[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" -I "$out/macos" -parse-as-library \
    -module-name CryptoX509 -emit-module -emit-module-path "$out/macos/CryptoX509.swiftmodule" \
    -emit-object -o "$out/macos/CryptoX509.o" "$root"/Sources/CryptoX509/*.swift
print "CryptoX509 (macos): ok ($(stat -f %z "$out/macos/CryptoX509.o") bytes)"

print "=== Building & Running CryptoCoreTests (pure Embedded Swift) ==="
"$TC/bin/swiftc" "${common[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" -I "$out/macos" -parse-as-library \
    -module-name CryptoCoreTests -emit-object -o "$out/macos/CryptoCoreTests.o" \
    "$root/Sources/CryptoCoreTests/Main.swift"

"$TC/bin/clang" -target arm64-apple-macos27.0 -isysroot "$mac_sdk" -fuse-ld="$ld" \
    "$out/macos/SIMDKit.o" "$out/macos/CryptoCore.o" "$out/macos/CryptoX509.o" "$out/macos/CryptoCoreTests.o" \
    "$TC/lib/swift/embedded/arm64-apple-macos/libswiftUnicodeDataTables.a" \
    -Wl,-dead_strip -Wl,-dead_strip_dylibs -Wl,-x -Wl,-no_exported_symbols \
    -o "$out/macos/CryptoCoreTests"

"$out/macos/CryptoCoreTests"
print "CryptoCoreTests binary size: $(stat -f %z "$out/macos/CryptoCoreTests") bytes"
"$TC/bin/llvm-objdump" --macho --dylibs-used "$out/macos/CryptoCoreTests"

print "=== Building SIMDKit + CryptoCore + CryptoX509 (ios arm64-apple-ios27.0 Embedded Swift) ==="
"$TC/bin/swiftc" "${common[@]}" -target arm64-apple-ios27.0 -Xfrontend -target-cpu -Xfrontend apple-a15 \
    -sdk "$ios_sdk" -parse-as-library \
    -module-name SIMDKit -emit-module -emit-module-path "$out/ios/SIMDKit.swiftmodule" \
    -emit-object -o "$out/ios/SIMDKit.o" "$simd_root"/Sources/SIMDKit/*.swift

"$TC/bin/swiftc" "${common[@]}" -target arm64-apple-ios27.0 -Xfrontend -target-cpu -Xfrontend apple-a15 \
    -sdk "$ios_sdk" -I "$out/ios" -parse-as-library \
    -module-name CryptoCore -emit-module -emit-module-path "$out/ios/CryptoCore.swiftmodule" \
    -emit-object -o "$out/ios/CryptoCore.o" "$root"/Sources/CryptoCore/*.swift
print "CryptoCore (ios): ok ($(stat -f %z "$out/ios/CryptoCore.o") bytes)"

"$TC/bin/swiftc" "${common[@]}" -target arm64-apple-ios27.0 -Xfrontend -target-cpu -Xfrontend apple-a15 \
    -sdk "$ios_sdk" -I "$out/ios" -parse-as-library \
    -module-name CryptoX509 -emit-module -emit-module-path "$out/ios/CryptoX509.swiftmodule" \
    -emit-object -o "$out/ios/CryptoX509.o" "$root"/Sources/CryptoX509/*.swift
print "CryptoX509 (ios): ok ($(stat -f %z "$out/ios/CryptoX509.o") bytes)"
