#!/bin/zsh
# Compiles every module as Embedded Swift with strict memory safety and warnings as errors, checks that none of them says `unsafe`, and runs the
# test program without the standard runtime. Usage: Tools/audit.sh [path to swiftc] [ios]
set -eo pipefail
root=${0:A:h:h} swiftc=${1:-swiftc} out=$(mktemp -d) target=arm64-apple-macosx27.0 sdk=macosx
trap "rm -rf '$out'" EXIT
[[ $2 == ios ]] && target=arm64-apple-ios27.0 sdk=iphoneos
export SDKROOT=$(xcrun --sdk $sdk --show-sdk-path)
flags=(-O -wmo -target $target -parse-as-library -swift-version 6 -enable-experimental-feature Embedded -enable-experimental-feature Lifetimes
       -enable-experimental-feature SafeInteropWrappers -strict-memory-safety -warnings-as-errors -I $out -I $root/Sources/CTimingSafe/include
       -enable-upcoming-feature InternalImportsByDefault -enable-upcoming-feature NonisolatedNonsendingByDefault)
failed=0
for m in SIMDKit NetTypes ASN1 CryptoCore CryptoX509 CryptoCoreTests; do
    sources=($root/Sources/$m(N) $root/.build/checkouts/*/Sources/$m(N) $root/../swift-simd/Sources/$m(N))
    if $swiftc $flags -module-name $m -emit-module -emit-module-path $out/$m.swiftmodule -emit-object -o $out/$m.o $sources[1]/**/*.swift 2> $out/log; then
        print "$m: ok ($(stat -f %z $out/$m.o) bytes)"
    else
        print "$m: FAILED"; grep -E "error:|warning:|Stack dump" -A3 $out/log | head -40 || tail -20 $out/log; failed=1
    fi
    # Comments may use the word.
    if sed 's,//.*,,' $sources[1]/**/*.swift | grep -nE '(^|[^a-zA-Z])(unsafe|@safe|@unchecked)([^a-zA-Z]|$)|Unsafe[A-Z][a-zA-Z]*Pointer'; then
        print "$m: contains unsafe code"; failed=1
    fi
done
if [[ $failed == 0 && $sdk == macosx ]]; then
    tables=$(cd ${swiftc:A:h}/../lib/swift/embedded/arm64-apple-macos && pwd)/libswiftUnicodeDataTables.a
    xcrun clang -target $target $out/*.o $tables -Wl,-dead_strip -o $out/tests && $out/tests | tail -1 || failed=1
fi
exit $failed
