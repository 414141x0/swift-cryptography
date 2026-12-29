#!/bin/zsh
# Pure Embedded Swift build & official RFC/NIST + NetTypes + ASN1 + X.509 test suite (macOS + iOS arm64).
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

build_platform() {
    local os=$1 triple=$2 sdk=$3
    local -a cpu=()
    [[ "$os" == "ios" ]] && cpu=(-Xfrontend -target-cpu -Xfrontend apple-a15)
    local dir="$out/$os"

    print "=== Building SIMDKit + NetTypes + ASN1 + CryptoCore + CryptoX509 ($os Embedded Swift) ==="
    "$TC/bin/swiftc" "${common[@]}" -target "$triple" "${cpu[@]}" -sdk "$sdk" -parse-as-library \
        -module-name SIMDKit -emit-module -emit-module-path "$dir/SIMDKit.swiftmodule" \
        -emit-object -o "$dir/SIMDKit.o" "$simd_root"/Sources/SIMDKit/*.swift

    "$TC/bin/swiftc" "${common[@]}" -target "$triple" "${cpu[@]}" -sdk "$sdk" -parse-as-library \
        -module-name NetTypes -emit-module -emit-module-path "$dir/NetTypes.swiftmodule" \
        -emit-object -o "$dir/NetTypes.o" "$root"/Sources/NetTypes/*.swift
    print "NetTypes ($os): ok ($(stat -f %z "$dir/NetTypes.o") bytes)"

    "$TC/bin/swiftc" "${common[@]}" -target "$triple" "${cpu[@]}" -sdk "$sdk" -I "$dir" -parse-as-library \
        -module-name ASN1 -emit-module -emit-module-path "$dir/ASN1.swiftmodule" \
        -emit-object -o "$dir/ASN1.o" "$root"/Sources/ASN1/*.swift
    print "ASN1 ($os): ok ($(stat -f %z "$dir/ASN1.o") bytes)"

    "$TC/bin/swiftc" "${common[@]}" -target "$triple" "${cpu[@]}" -sdk "$sdk" -I "$dir" -parse-as-library \
        -module-name CryptoCore -emit-module -emit-module-path "$dir/CryptoCore.swiftmodule" \
        -emit-object -o "$dir/CryptoCore.o" "$root"/Sources/CryptoCore/*.swift
    print "CryptoCore ($os): ok ($(stat -f %z "$dir/CryptoCore.o") bytes)"

    "$TC/bin/swiftc" "${common[@]}" -target "$triple" "${cpu[@]}" -sdk "$sdk" -I "$dir" -parse-as-library \
        -module-name CryptoX509 -emit-module -emit-module-path "$dir/CryptoX509.swiftmodule" \
        -emit-object -o "$dir/CryptoX509.o" "$root"/Sources/CryptoX509/*.swift
    print "CryptoX509 ($os): ok ($(stat -f %z "$dir/CryptoX509.o") bytes)"
}

build_platform macos arm64-apple-macos27.0 "$mac_sdk"

print "=== Building & Running CryptoCoreTests (pure Embedded Swift) ==="
"$TC/bin/swiftc" "${common[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" -I "$out/macos" -parse-as-library \
    -module-name CryptoCoreTests -emit-object -o "$out/macos/CryptoCoreTests.o" \
    "$root/Sources/CryptoCoreTests/Main.swift"

"$TC/bin/clang" -target arm64-apple-macos27.0 -isysroot "$mac_sdk" -fuse-ld="$ld" \
    "$out/macos/SIMDKit.o" "$out/macos/NetTypes.o" "$out/macos/ASN1.o" \
    "$out/macos/CryptoCore.o" "$out/macos/CryptoX509.o" "$out/macos/CryptoCoreTests.o" \
    "$TC/lib/swift/embedded/arm64-apple-macos/libswiftUnicodeDataTables.a" \
    -Wl,-dead_strip -Wl,-dead_strip_dylibs -Wl,-x -Wl,-no_exported_symbols \
    -o "$out/macos/CryptoCoreTests"

"$out/macos/CryptoCoreTests"
print "CryptoCoreTests binary size: $(stat -f %z "$out/macos/CryptoCoreTests") bytes"
"$TC/bin/llvm-objdump" --macho --dylibs-used "$out/macos/CryptoCoreTests"

build_platform ios arm64-apple-ios27.0 "$ios_sdk"
