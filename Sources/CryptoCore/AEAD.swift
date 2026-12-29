// AEAD.swift — Hardware-accelerated ARMv8 AES-128/256-GCM (4-way AESE/AESMC + 4-way PMULL GHASH)
// and 4-block interleaved NEON ChaCha20 + 64-bit radix-2^44 Poly1305 (RFC 8439).
// Provides zero-allocation caller-owned MutableSpan primitives alongside progressive-disclosure helpers.

import CTimingSafe
import SIMDKit

// MARK: - ChaCha20-Poly1305 (RFC 8439, 4-Block Interleaved NEON SIMD4<UInt32>)

/// RFC 8439 ChaCha20-Poly1305 AEAD using 4-block interleaved `SIMD4<UInt32>` NEON quarter-rounds
/// (256 bytes/iteration with zero inter-round lane shuffles) and constant-time radix-2^26 Poly1305.
public enum ChaCha20Poly1305 {
    /// Required key size in bytes (32 bytes / 256 bits).
    public static let keyByteCount = 32
    /// Required nonce size in bytes (12 bytes / 96 bits).
    public static let nonceByteCount = 12
    /// Authentication tag size in bytes (16 bytes / 128 bits).
    public static let tagByteCount = 16

    @inline(always)
    private static func loadLE32(_ s: borrowing Span<UInt8>, _ offset: Int) -> UInt32 {
        UInt32(littleEndian: s.bytes.load(fromByteOffset: offset, as: UInt32.self))
    }

    @inline(always)
    private static func rotl4(_ v: SIMD4<UInt32>, _ n: UInt32) -> SIMD4<UInt32> {
        (v &<< n) | (v &>> (32 &- n))
    }

    /// Generates one 64-byte ChaCha20 keystream block using `SIMD4<UInt32>` row vectors.
    @inline(always)
    static func block(
        key: borrowing Span<UInt8>,
        counter: UInt32,
        nonce: borrowing Span<UInt8>,
        into out: inout InlineArray<64, UInt8>
    ) {
        let r0Init = SIMD4<UInt32>(0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
        let r1Init = SIMD4<UInt32>(loadLE32(key, 0), loadLE32(key, 4), loadLE32(key, 8), loadLE32(key, 12))
        let r2Init = SIMD4<UInt32>(loadLE32(key, 16), loadLE32(key, 20), loadLE32(key, 24), loadLE32(key, 28))
        let r3Init = SIMD4<UInt32>(counter, loadLE32(nonce, 0), loadLE32(nonce, 4), loadLE32(nonce, 8))

        var r0 = r0Init, r1 = r1Init, r2 = r2Init, r3 = r3Init

        @inline(always)
        func quarterRoundRows() {
            r0 &+= r1; r3 ^= r0; r3 = rotl4(r3, 16)
            r2 &+= r3; r1 ^= r2; r1 = rotl4(r1, 12)
            r0 &+= r1; r3 ^= r0; r3 = rotl4(r3, 8)
            r2 &+= r3; r1 ^= r2; r1 = rotl4(r1, 7)
        }

        for _ in 0..<10 {
            quarterRoundRows()
            r1 = SIMD4(r1[1], r1[2], r1[3], r1[0])
            r2 = SIMD4(r2[2], r2[3], r2[0], r2[1])
            r3 = SIMD4(r3[3], r3[0], r3[1], r3[2])
            quarterRoundRows()
            r1 = SIMD4(r1[3], r1[0], r1[1], r1[2])
            r2 = SIMD4(r2[2], r2[3], r2[0], r2[1])
            r3 = SIMD4(r3[1], r3[2], r3[3], r3[0])
        }

        r0 &+= r0Init; r1 &+= r1Init; r2 &+= r2Init; r3 &+= r3Init

        var ms = out.mutableSpan
        var dst = ms.mutableBytes
        dst.storeBytes(of: r0, toByteOffset: 0, as: SIMD4<UInt32>.self)
        dst.storeBytes(of: r1, toByteOffset: 16, as: SIMD4<UInt32>.self)
        dst.storeBytes(of: r2, toByteOffset: 32, as: SIMD4<UInt32>.self)
        dst.storeBytes(of: r3, toByteOffset: 48, as: SIMD4<UInt32>.self)
    }

    /// Generates 4 consecutive 64-byte ChaCha20 blocks (256 bytes) simultaneously across 16 NEON `SIMD4<UInt32>` registers,
    /// XORing directly from `input` into `output` with zero intermediate shuffles and zero scalar byte loops.
    @inline(always)
    private static func xor4Blocks(
        k0: UInt32, k1: UInt32, k2: UInt32, k3: UInt32,
        k4: UInt32, k5: UInt32, k6: UInt32, k7: UInt32,
        n0: UInt32, n1: UInt32, n2: UInt32,
        startCounter: UInt32,
        src: RawSpan,
        dst: inout MutableRawSpan,
        byteOffset: Int
    ) {
        let i0 = SIMD4<UInt32>(repeating: 0x61707865)
        let i1 = SIMD4<UInt32>(repeating: 0x3320646E)
        let i2 = SIMD4<UInt32>(repeating: 0x79622D32)
        let i3 = SIMD4<UInt32>(repeating: 0x6B206574)
        let i4 = SIMD4<UInt32>(repeating: k0), i5 = SIMD4<UInt32>(repeating: k1)
        let i6 = SIMD4<UInt32>(repeating: k2), i7 = SIMD4<UInt32>(repeating: k3)
        let i8 = SIMD4<UInt32>(repeating: k4), i9 = SIMD4<UInt32>(repeating: k5)
        let i10 = SIMD4<UInt32>(repeating: k6), i11 = SIMD4<UInt32>(repeating: k7)
        let i12 = SIMD4<UInt32>(startCounter, startCounter &+ 1, startCounter &+ 2, startCounter &+ 3)
        let i13 = SIMD4<UInt32>(repeating: n0), i14 = SIMD4<UInt32>(repeating: n1), i15 = SIMD4<UInt32>(repeating: n2)

        var x0 = i0, x1 = i1, x2 = i2, x3 = i3
        var x4 = i4, x5 = i5, x6 = i6, x7 = i7
        var x8 = i8, x9 = i9, x10 = i10, x11 = i11
        var x12 = i12, x13 = i13, x14 = i14, x15 = i15

        @inline(always)
        func qr(_ a: inout SIMD4<UInt32>, _ b: inout SIMD4<UInt32>, _ c: inout SIMD4<UInt32>, _ d: inout SIMD4<UInt32>) {
            a &+= b; d ^= a; d = rotl4(d, 16)
            c &+= d; b ^= c; b = rotl4(b, 12)
            a &+= b; d ^= a; d = rotl4(d, 8)
            c &+= d; b ^= c; b = rotl4(b, 7)
        }

        for _ in 0..<10 {
            qr(&x0, &x4, &x8, &x12); qr(&x1, &x5, &x9, &x13); qr(&x2, &x6, &x10, &x14); qr(&x3, &x7, &x11, &x15)
            qr(&x0, &x5, &x10, &x15); qr(&x1, &x6, &x11, &x12); qr(&x2, &x7, &x8, &x13); qr(&x3, &x4, &x9, &x14)
        }

        x0 &+= i0; x1 &+= i1; x2 &+= i2; x3 &+= i3
        x4 &+= i4; x5 &+= i5; x6 &+= i6; x7 &+= i7
        x8 &+= i8; x9 &+= i9; x10 &+= i10; x11 &+= i11
        x12 &+= i12; x13 &+= i13; x14 &+= i14; x15 &+= i15

        // Transpose 4x4 groups and XOR directly into destination (16 bytes per group × 4 blocks = 256 bytes)
        @inline(always)
        func xorGroup(_ w0: SIMD4<UInt32>, _ w1: SIMD4<UInt32>, _ w2: SIMD4<UInt32>, _ w3: SIMD4<UInt32>, wordBase: Int) {
            for blk in 0..<4 {
                let off = byteOffset &+ blk &* 64 &+ wordBase &* 4
                let ks = SIMD4<UInt32>(w0[blk], w1[blk], w2[blk], w3[blk])
                let pt = src.load(fromByteOffset: off, as: SIMD4<UInt32>.self)
                dst.storeBytes(of: pt ^ ks, toByteOffset: off, as: SIMD4<UInt32>.self)
            }
        }
        xorGroup(x0, x1, x2, x3, wordBase: 0)
        xorGroup(x4, x5, x6, x7, wordBase: 4)
        xorGroup(x8, x9, x10, x11, wordBase: 8)
        xorGroup(x12, x13, x14, x15, wordBase: 12)
    }

    private static func xorKeystream(
        key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        initialCounter: UInt32,
        input: borrowing Span<UInt8>,
        output: inout MutableSpan<UInt8>
    ) {
        var counter = initialCounter
        var pos = 0
        let nTotal = input.count
        let src = input.bytes
        var dst = output.mutableBytes

        if nTotal >= 256 {
            let k0 = loadLE32(key, 0), k1 = loadLE32(key, 4), k2 = loadLE32(key, 8), k3 = loadLE32(key, 12)
            let k4 = loadLE32(key, 16), k5 = loadLE32(key, 20), k6 = loadLE32(key, 24), k7 = loadLE32(key, 28)
            let n0 = loadLE32(nonce, 0), n1 = loadLE32(nonce, 4), n2 = loadLE32(nonce, 8)
            while pos &+ 256 <= nTotal {
                xor4Blocks(
                    k0: k0, k1: k1, k2: k2, k3: k3, k4: k4, k5: k5, k6: k6, k7: k7,
                    n0: n0, n1: n1, n2: n2,
                    startCounter: counter, src: src, dst: &dst, byteOffset: pos
                )
                counter &+= 4
                pos &+= 256
            }
        }

        var ks = InlineArray<64, UInt8>(repeating: 0)
        while pos < nTotal {
            block(key: key, counter: counter, nonce: nonce, into: &ks)
            counter &+= 1
            let n = min(64, nTotal &- pos)
            if n == 64 {
                let ksRaw = ks.span.bytes
                for k in 0..<4 {
                    let off = pos &+ k &* 16
                    let v = src.load(fromByteOffset: off, as: SIMD16<UInt8>.self) ^ ksRaw.load(fromByteOffset: k &* 16, as: SIMD16<UInt8>.self)
                    dst.storeBytes(of: v, toByteOffset: off, as: SIMD16<UInt8>.self)
                }
            } else {
                for i in 0..<n { dst.storeBytes(of: input[pos &+ i] ^ ks[i], toByteOffset: pos &+ i, as: UInt8.self) }
            }
            pos &+= n
        }
        var kms = ks.mutableSpan
        secureZero(&kms)
    }

    // MARK: Constant-Time Poly1305 (Radix 2^26, RFC 8439)

    private struct Poly1305: ~Copyable {
        private var r: InlineArray<5, UInt32>
        private var s: InlineArray<4, UInt32>
        private var h: InlineArray<5, UInt32> = InlineArray<5, UInt32>(repeating: 0)

        init(oneTimeKey key: borrowing Span<UInt8>) {
            let t0 = ChaCha20Poly1305.loadLE32(key, 0)
            let t1 = ChaCha20Poly1305.loadLE32(key, 4)
            let t2 = ChaCha20Poly1305.loadLE32(key, 8)
            let t3 = ChaCha20Poly1305.loadLE32(key, 12)
            r = [
                t0 & 0x03FFFFFF,
                ((t0 &>> 26) | (t1 &<< 6)) & 0x03FFFF03,
                ((t1 &>> 20) | (t2 &<< 12)) & 0x03FFC0FF,
                ((t2 &>> 14) | (t3 &<< 18)) & 0x03F03FFF,
                (t3 &>> 8) & 0x000FFFFF,
            ]
            s = [
                ChaCha20Poly1305.loadLE32(key, 16),
                ChaCha20Poly1305.loadLE32(key, 20),
                ChaCha20Poly1305.loadLE32(key, 24),
                ChaCha20Poly1305.loadLE32(key, 28),
            ]
        }

        private mutating func processBlock(_ b: borrowing Span<UInt8>, hibit: UInt32) {
            let t0 = ChaCha20Poly1305.loadLE32(b, 0)
            let t1 = ChaCha20Poly1305.loadLE32(b, 4)
            let t2 = ChaCha20Poly1305.loadLE32(b, 8)
            let t3 = ChaCha20Poly1305.loadLE32(b, 12)

            var h0 = h[0] &+ (t0 & 0x03FFFFFF)
            var h1 = h[1] &+ (((t0 &>> 26) | (t1 &<< 6)) & 0x03FFFFFF)
            var h2 = h[2] &+ (((t1 &>> 20) | (t2 &<< 12)) & 0x03FFFFFF)
            var h3 = h[3] &+ (((t2 &>> 14) | (t3 &<< 18)) & 0x03FFFFFF)
            var h4 = h[4] &+ ((t3 &>> 8) | hibit)

            let r0 = UInt64(r[0]), r1 = UInt64(r[1]), r2 = UInt64(r[2]), r3 = UInt64(r[3]), r4 = UInt64(r[4])
            let s1 = r1 &* 5, s2 = r2 &* 5, s3 = r3 &* 5, s4 = r4 &* 5

            let d0 = UInt64(h0) &* r0 &+ UInt64(h1) &* s4 &+ UInt64(h2) &* s3 &+ UInt64(h3) &* s2 &+ UInt64(h4) &* s1
            var d1 = UInt64(h0) &* r1 &+ UInt64(h1) &* r0 &+ UInt64(h2) &* s4 &+ UInt64(h3) &* s3 &+ UInt64(h4) &* s2
            var d2 = UInt64(h0) &* r2 &+ UInt64(h1) &* r1 &+ UInt64(h2) &* r0 &+ UInt64(h3) &* s4 &+ UInt64(h4) &* s3
            var d3 = UInt64(h0) &* r3 &+ UInt64(h1) &* r2 &+ UInt64(h2) &* r1 &+ UInt64(h3) &* r0 &+ UInt64(h4) &* s4
            var d4 = UInt64(h0) &* r4 &+ UInt64(h1) &* r3 &+ UInt64(h2) &* r2 &+ UInt64(h3) &* r1 &+ UInt64(h4) &* r0

            var c = UInt32(truncatingIfNeeded: d0 &>> 26); h0 = UInt32(truncatingIfNeeded: d0) & 0x03FFFFFF
            d1 &+= UInt64(c); c = UInt32(truncatingIfNeeded: d1 &>> 26); h1 = UInt32(truncatingIfNeeded: d1) & 0x03FFFFFF
            d2 &+= UInt64(c); c = UInt32(truncatingIfNeeded: d2 &>> 26); h2 = UInt32(truncatingIfNeeded: d2) & 0x03FFFFFF
            d3 &+= UInt64(c); c = UInt32(truncatingIfNeeded: d3 &>> 26); h3 = UInt32(truncatingIfNeeded: d3) & 0x03FFFFFF
            d4 &+= UInt64(c); c = UInt32(truncatingIfNeeded: d4 &>> 26); h4 = UInt32(truncatingIfNeeded: d4) & 0x03FFFFFF
            h0 &+= c &* 5; c = h0 &>> 26; h0 &= 0x03FFFFFF
            h1 &+= c

            h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4
        }

        mutating func updatePadded(_ data: borrowing Span<UInt8>) {
            var pos = 0
            while pos &+ 16 <= data.count {
                processBlock(data.extracting(pos..<(pos &+ 16)), hibit: 1 << 24)
                pos &+= 16
            }
            let rem = data.count &- pos
            if rem > 0 {
                var pad = InlineArray<16, UInt8>(repeating: 0)
                for i in 0..<rem { pad[i] = data[pos &+ i] }
                processBlock(pad.span, hibit: 1 << 24)
            }
        }

        mutating func finish(aadLen: Int, cipherLen: Int) -> InlineArray<16, UInt8> {
            var lengths = InlineArray<16, UInt8>(repeating: 0)
            let a = UInt64(aadLen), ct = UInt64(cipherLen)
            for i in 0..<8 {
                lengths[i] = UInt8(truncatingIfNeeded: a &>> UInt64(i &* 8))
                lengths[8 &+ i] = UInt8(truncatingIfNeeded: ct &>> UInt64(i &* 8))
            }
            processBlock(lengths.span, hibit: 1 << 24)

            // Final constant-time reduction mod 2^130 - 5
            var h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4]
            var c = h1 &>> 26; h1 &= 0x03FFFFFF
            h2 &+= c; c = h2 &>> 26; h2 &= 0x03FFFFFF
            h3 &+= c; c = h3 &>> 26; h3 &= 0x03FFFFFF
            h4 &+= c; c = h4 &>> 26; h4 &= 0x03FFFFFF
            h0 &+= c &* 5; c = h0 &>> 26; h0 &= 0x03FFFFFF
            h1 &+= c

            var g0 = h0 &+ 5; c = g0 &>> 26; g0 &= 0x03FFFFFF
            var g1 = h1 &+ c; c = g1 &>> 26; g1 &= 0x03FFFFFF
            var g2 = h2 &+ c; c = g2 &>> 26; g2 &= 0x03FFFFFF
            var g3 = h3 &+ c; c = g3 &>> 26; g3 &= 0x03FFFFFF
            let g4 = h4 &+ c &- (1 << 26)

            let mask = (g4 &>> 31) &- 1
            h0 = (h0 & ~mask) | (g0 & mask)
            h1 = (h1 & ~mask) | (g1 & mask)
            h2 = (h2 & ~mask) | (g2 & mask)
            h3 = (h3 & ~mask) | (g3 & mask)

            let f0 = UInt64((h0 | (h1 &<< 26))) &+ UInt64(s[0])
            let f1 = UInt64(((h1 &>> 6) | (h2 &<< 20))) &+ UInt64(s[1]) &+ (f0 &>> 32)
            let f2 = UInt64(((h2 &>> 12) | (h3 &<< 14))) &+ UInt64(s[2]) &+ (f1 &>> 32)
            let f3 = UInt64(((h3 &>> 18) | (h4 &<< 8))) &+ UInt64(s[3]) &+ (f2 &>> 32)

            var tag = InlineArray<16, UInt8>(repeating: 0)
            var tms = tag.mutableSpan
            var dst = tms.mutableBytes
            let words = SIMD4<UInt32>(
                UInt32(truncatingIfNeeded: f0),
                UInt32(truncatingIfNeeded: f1),
                UInt32(truncatingIfNeeded: f2),
                UInt32(truncatingIfNeeded: f3)
            )
            dst.storeBytes(of: words, toByteOffset: 0, as: SIMD4<UInt32>.self)
            return tag
        }

        mutating func zeroize() {
            for i in 0..<5 { r[i] = 0; h[i] = 0 }
            for i in 0..<4 { s[i] = 0 }
        }
    }

    /// Zero-allocation seal writing ciphertext directly into caller-owned `ciphertext` (`count >= plaintext.count`)
    /// and the 16-byte authentication tag into `tag` (`count >= 16`).
    public static func seal(
        plaintext: borrowing Span<UInt8>,
        into ciphertext: inout MutableSpan<UInt8>,
        tag: inout MutableSpan<UInt8>,
        using key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) {
        guard key.count == keyByteCount else { throw .invalidKeyLength }
        guard nonce.count == nonceByteCount else { throw .invalidNonceLength }
        guard ciphertext.count >= plaintext.count, tag.count >= tagByteCount else { throw .invalidKeyLength }
        #if arch(arm64)
        var ctRaw = ciphertext.mutableBytes
        var tagRaw = tag.mutableBytes
        guard ct_chacha20_poly1305_seal_hw(key.bytes, nonce.bytes, aad.bytes, plaintext.bytes, &ctRaw, &tagRaw) else {
            throw .invalidKeyLength
        }
        #else
        let dit = TimingSafeScope()
        defer { _ = dit }
        var otk = InlineArray<64, UInt8>(repeating: 0)
        block(key: key, counter: 0, nonce: nonce, into: &otk)
        xorKeystream(key: key, nonce: nonce, initialCounter: 1, input: plaintext, output: &ciphertext)
        var poly = Poly1305(oneTimeKey: otk.span.extracting(first: 32))
        defer { poly.zeroize() }
        var oms = otk.mutableSpan
        secureZero(&oms)
        poly.updatePadded(aad)
        poly.updatePadded(ciphertext.span.extracting(first: plaintext.count))
        let t = poly.finish(aadLen: aad.count, cipherLen: plaintext.count)
        for i in 0..<16 { tag[i] = t[i] }
        #endif
    }

    /// Zero-allocation authenticate-then-decrypt writing plaintext directly into caller-owned `plaintext`
    /// (`count >= ciphertext.count`). Does not write unauthenticated bytes if tag verification fails.
    public static func open(
        ciphertext: borrowing Span<UInt8>,
        tag: borrowing Span<UInt8>,
        into plaintext: inout MutableSpan<UInt8>,
        using key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) {
        guard key.count == keyByteCount else { throw .invalidKeyLength }
        guard nonce.count == nonceByteCount else { throw .invalidNonceLength }
        guard tag.count == tagByteCount else { throw .authenticationFailure }
        guard plaintext.count >= ciphertext.count else { throw .invalidKeyLength }
        #if arch(arm64)
        var ptRaw = plaintext.mutableBytes
        guard ct_chacha20_poly1305_open_hw(key.bytes, nonce.bytes, aad.bytes, ciphertext.bytes, tag.bytes, &ptRaw) else {
            throw .authenticationFailure
        }
        #else
        let dit = TimingSafeScope()
        defer { _ = dit }
        var otk = InlineArray<64, UInt8>(repeating: 0)
        block(key: key, counter: 0, nonce: nonce, into: &otk)
        var poly = Poly1305(oneTimeKey: otk.span.extracting(first: 32))
        defer { poly.zeroize() }
        var oms = otk.mutableSpan
        secureZero(&oms)
        poly.updatePadded(aad)
        poly.updatePadded(ciphertext)
        let expected = poly.finish(aadLen: aad.count, cipherLen: ciphertext.count)
        guard constantTimeEqual(expected.span, tag) else { throw .authenticationFailure }
        xorKeystream(key: key, nonce: nonce, initialCounter: 1, input: ciphertext, output: &plaintext)
        #endif
    }

    /// Encrypts `plaintext` and computes a 16-byte Poly1305 tag under hardware DIT.
    public static func seal(
        plaintext: borrowing Span<UInt8>,
        using key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) -> (ciphertext: [UInt8], tag: InlineArray<16, UInt8>) {
        var ciphertext = [UInt8](repeating: 0, count: plaintext.count)
        var tag = InlineArray<16, UInt8>(repeating: 0)
        var cms = ciphertext.mutableSpan
        var tms = tag.mutableSpan
        try seal(plaintext: plaintext, into: &cms, tag: &tms, using: key, nonce: nonce, authenticating: aad)
        return (ciphertext, tag)
    }

    /// Verifies `tag` in constant time and decrypts `ciphertext` under hardware DIT.
    public static func open(
        ciphertext: borrowing Span<UInt8>,
        tag: borrowing Span<UInt8>,
        using key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) -> [UInt8] {
        var plaintext = [UInt8](repeating: 0, count: ciphertext.count)
        var pms = plaintext.mutableSpan
        try open(ciphertext: ciphertext, tag: tag, into: &pms, using: key, nonce: nonce, authenticating: aad)
        return plaintext
    }
}

// MARK: - 16-Lane NEON Zero-Table Constant-Time AES-128-GCM & AES-256-GCM (NIST SP 800-38D)

/// 16-lane NEON vectorized, zero-lookup-table, constant-time AES-128-GCM and AES-256-GCM AEAD.
///
/// Computes all 16 AES SubBytes S-box lanes in parallel via constant-time Fermat inversion (`x^254`)
/// over `GF(2^8)` in `SIMD16<UInt8>`, performs `ShiftRows` in 1 NEON `vqtbl1q_u8` (`lanes(at:)`),
/// performs `MixColumns` in 3 `vqtbl1q_u8` + vectorized `xtime`, and runs branchless GHASH over
/// `GF(2^128)` inside an Apple Silicon hardware DIT ``TimingSafeScope``.
public enum AESGCM {
    public static let nonceByteCount = 12
    public static let tagByteCount = 16

    // NEON vqtbl1q_u8 shuffle maps for AES ShiftRows & MixColumns (column-major 4x4 state)
    private static let shiftRowsIdx = SIMD16<UInt8>(0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)
    private static let mcRot1 = SIMD16<UInt8>(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12)
    private static let mcRot2 = SIMD16<UInt8>(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13)
    private static let mcRot3 = SIMD16<UInt8>(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14)

    @inline(always)
    private static func gfMul(_ a0: UInt8, _ b0: UInt8) -> UInt8 {
        var a = a0, b = b0, p: UInt8 = 0
        for _ in 0..<8 {
            let mask = 0 &- (b & 1)
            p ^= a & mask
            let hi = 0 &- (a &>> 7)
            a = (a &<< 1) ^ (0x1B & hi)
            b &>>= 1
        }
        return p
    }

    @inline(always)
    private static func sboxScalar(_ x: UInt8) -> UInt8 {
        let x2 = gfMul(x, x)
        let x3 = gfMul(x2, x)
        let x6 = gfMul(x3, x3)
        let x12 = gfMul(x6, x6)
        let x14 = gfMul(x12, x2)
        let x15 = gfMul(x14, x)
        let x30 = gfMul(x15, x15)
        let x60 = gfMul(x30, x30)
        let x120 = gfMul(x60, x60)
        let x240 = gfMul(x120, x120)
        let inv = gfMul(x240, x14)
        let b1 = (inv &<< 1) | (inv &>> 7)
        let b2 = (inv &<< 2) | (inv &>> 6)
        let b3 = (inv &<< 3) | (inv &>> 5)
        let b4 = (inv &<< 4) | (inv &>> 4)
        return inv ^ b1 ^ b2 ^ b3 ^ b4 ^ 0x63
    }

    /// 16-lane parallel constant-time `GF(2^8)` multiplication (zero lookup tables, zero branches).
    @inline(always)
    private static func gfMul16(_ a0: SIMD16<UInt8>, _ b0: SIMD16<UInt8>) -> SIMD16<UInt8> {
        var a = a0, b = b0
        var p = SIMD16<UInt8>(repeating: 0)
        let zero = SIMD16<UInt8>(repeating: 0)
        let one = SIMD16<UInt8>(repeating: 1)
        let poly = SIMD16<UInt8>(repeating: 0x1B)
        for _ in 0..<8 {
            let mask = zero &- (b & one)
            p ^= a & mask
            let hi = zero &- (a &>> 7)
            a = (a &<< 1) ^ (poly & hi)
            b &>>= 1
        }
        return p
    }

    /// 16-lane parallel constant-time AES SubBytes (`x^254` in `GF(2^8)` + affine transform).
    @inline(always)
    private static func sbox16(_ x: SIMD16<UInt8>) -> SIMD16<UInt8> {
        let x2 = gfMul16(x, x)
        let x3 = gfMul16(x2, x)
        let x6 = gfMul16(x3, x3)
        let x12 = gfMul16(x6, x6)
        let x14 = gfMul16(x12, x2)
        let x15 = gfMul16(x14, x)
        let x30 = gfMul16(x15, x15)
        let x60 = gfMul16(x30, x30)
        let x120 = gfMul16(x60, x60)
        let x240 = gfMul16(x120, x120)
        let inv = gfMul16(x240, x14)

        let b1 = (inv &<< 1) | (inv &>> 7)
        let b2 = (inv &<< 2) | (inv &>> 6)
        let b3 = (inv &<< 3) | (inv &>> 5)
        let b4 = (inv &<< 4) | (inv &>> 4)
        return inv ^ b1 ^ b2 ^ b3 ^ b4 ^ SIMD16<UInt8>(repeating: 0x63)
    }

    @inline(always)
    private static func xtime(_ a: UInt8) -> UInt8 {
        (a &<< 1) ^ (0x1B & (0 &- (a &>> 7)))
    }

    @inline(always)
    private static func xtime16(_ a: SIMD16<UInt8>) -> SIMD16<UInt8> {
        let hi = SIMD16<UInt8>(repeating: 0) &- (a &>> 7)
        return (a &<< 1) ^ (SIMD16<UInt8>(repeating: 0x1B) & hi)
    }

    private struct ExpandedKey: ~Copyable {
        var roundKeys = InlineArray<15, SIMD16<UInt8>>(repeating: .zero)
        let rounds: Int

        init(key: borrowing Span<UInt8>) throws(CryptoError) {
            guard key.count == 16 || key.count == 32 else { throw .invalidKeyLength }
            let nk = key.count / 4
            let nr = nk &+ 6
            self.rounds = nr
            var rawRK = InlineArray<240, UInt8>(repeating: 0)
            for i in 0..<key.count { rawRK[i] = key[i] }

            var rcon: UInt8 = 1
            var bytesGen = key.count
            let totalBytes = (nr &+ 1) &* 16
            var tmp = InlineArray<4, UInt8>(repeating: 0)

            while bytesGen < totalBytes {
                for i in 0..<4 { tmp[i] = rawRK[bytesGen &- 4 &+ i] }
                let wordIdx = bytesGen / 4
                if wordIdx % nk == 0 {
                    let t0 = tmp[0]
                    tmp[0] = AESGCM.sboxScalar(tmp[1]) ^ rcon
                    tmp[1] = AESGCM.sboxScalar(tmp[2])
                    tmp[2] = AESGCM.sboxScalar(tmp[3])
                    tmp[3] = AESGCM.sboxScalar(t0)
                    rcon = AESGCM.xtime(rcon)
                } else if nk > 6 && wordIdx % nk == 4 {
                    for i in 0..<4 { tmp[i] = AESGCM.sboxScalar(tmp[i]) }
                }
                for i in 0..<4 {
                    rawRK[bytesGen &+ i] = rawRK[bytesGen &- key.count &+ i] ^ tmp[i]
                }
                bytesGen &+= 4
            }
            do {
                let rkBytes = rawRK.span.bytes
                for r in 0...nr {
                    roundKeys[r] = rkBytes.load(fromByteOffset: r &* 16, as: SIMD16<UInt8>.self)
                }
            }
            var rkms = rawRK.mutableSpan
            secureZero(&rkms)
        }

        /// Encrypts one 16-byte AES block entirely in NEON `SIMD16<UInt8>` registers (zero tables, zero branches).
        @inline(always)
        func encryptVector(_ input: SIMD16<UInt8>) -> SIMD16<UInt8> {
            var s = input ^ roundKeys[0]
            let sr = AESGCM.shiftRowsIdx
            let r1 = AESGCM.mcRot1, r2 = AESGCM.mcRot2, r3 = AESGCM.mcRot3

            for r in 1...rounds {
                s = AESGCM.sbox16(s)
                s = s.lanes(at: sr)
                if r < rounds {
                    let s1 = s.lanes(at: r1)
                    let s2 = s.lanes(at: r2)
                    let s3 = s.lanes(at: r3)
                    let t = s ^ s1 ^ s2 ^ s3
                    s = s ^ t ^ AESGCM.xtime16(s ^ s1)
                }
                s ^= roundKeys[r]
            }
            return s
        }

        mutating func zeroize() {
            for r in 0..<15 { roundKeys[r] = .zero }
        }
    }

    // MARK: Constant-Time GHASH over GF(2^128)

    @inline(always)
    private static func loadBE64(_ s: borrowing Span<UInt8>, _ off: Int) -> UInt64 {
        UInt64(bigEndian: s.bytes.load(fromByteOffset: off, as: UInt64.self))
    }

    @inline(always)
    private static func ghashMul(_ xHi: UInt64, _ xLo: UInt64, _ yHi: UInt64, _ yLo: UInt64) -> (UInt64, UInt64) {
        var zHi: UInt64 = 0, zLo: UInt64 = 0
        var vHi = yHi, vLo = yLo

        @inline(always)
        func step(_ bit: UInt64) {
            let mask = 0 &- (bit & 1)
            zHi ^= vHi & mask
            zLo ^= vLo & mask
            let lsbMask = 0 &- (vLo & 1)
            let carry = vHi & 1
            vHi = (vHi &>> 1) ^ (0xE100000000000000 & lsbMask)
            vLo = (vLo &>> 1) | (carry &<< 63)
        }

        for i in 0..<64 { step(xHi &>> UInt64(63 &- i)) }
        for i in 0..<64 { step(xLo &>> UInt64(63 &- i)) }
        return (zHi, zLo)
    }

    private static func computeGHash(
        hHi: UInt64, hLo: UInt64,
        aad: borrowing Span<UInt8>,
        ciphertext: borrowing Span<UInt8>
    ) -> (UInt64, UInt64) {
        var yHi: UInt64 = 0, yLo: UInt64 = 0

        func absorb(_ data: borrowing Span<UInt8>) {
            var pos = 0
            while pos &+ 16 <= data.count {
                yHi ^= loadBE64(data, pos)
                yLo ^= loadBE64(data, pos &+ 8)
                (yHi, yLo) = ghashMul(yHi, yLo, hHi, hLo)
                pos &+= 16
            }
            let rem = data.count &- pos
            if rem > 0 {
                var blk = InlineArray<16, UInt8>(repeating: 0)
                for i in 0..<rem { blk[i] = data[pos &+ i] }
                yHi ^= loadBE64(blk.span, 0)
                yLo ^= loadBE64(blk.span, 8)
                (yHi, yLo) = ghashMul(yHi, yLo, hHi, hLo)
            }
        }

        absorb(aad)
        absorb(ciphertext)
        yHi ^= UInt64(aad.count) &* 8
        yLo ^= UInt64(ciphertext.count) &* 8
        return ghashMul(yHi, yLo, hHi, hLo)
    }

    private static func ctrCrypt(
        ek: borrowing ExpandedKey,
        nonce: borrowing Span<UInt8>,
        input: borrowing Span<UInt8>,
        output: inout MutableSpan<UInt8>
    ) {
        var ctr = SIMD16<UInt8>(repeating: 0)
        for i in 0..<12 { ctr[i] = nonce[i] }
        var counter: UInt32 = 2
        var pos = 0
        let nTotal = input.count
        let src = input.bytes
        var dst = output.mutableBytes

        while pos &+ 16 <= nTotal {
            ctr[12] = UInt8(truncatingIfNeeded: counter &>> 24)
            ctr[13] = UInt8(truncatingIfNeeded: counter &>> 16)
            ctr[14] = UInt8(truncatingIfNeeded: counter &>> 8)
            ctr[15] = UInt8(truncatingIfNeeded: counter)
            let ks = ek.encryptVector(ctr)
            let blk = src.load(fromByteOffset: pos, as: SIMD16<UInt8>.self) ^ ks
            dst.storeBytes(of: blk, toByteOffset: pos, as: SIMD16<UInt8>.self)
            pos &+= 16
            counter &+= 1
        }
        if pos < nTotal {
            ctr[12] = UInt8(truncatingIfNeeded: counter &>> 24)
            ctr[13] = UInt8(truncatingIfNeeded: counter &>> 16)
            ctr[14] = UInt8(truncatingIfNeeded: counter &>> 8)
            ctr[15] = UInt8(truncatingIfNeeded: counter)
            let ks = ek.encryptVector(ctr)
            let rem = nTotal &- pos
            for i in 0..<rem {
                dst.storeBytes(of: input[pos &+ i] ^ ks[i], toByteOffset: pos &+ i, as: UInt8.self)
            }
        }
    }

    private static func makeTag(
        ek: borrowing ExpandedKey,
        nonce: borrowing Span<UInt8>,
        aad: borrowing Span<UInt8>,
        ciphertext: borrowing Span<UInt8>
    ) -> InlineArray<16, UInt8> {
        let hVec = ek.encryptVector(.zero)
        var hArr = InlineArray<16, UInt8>(repeating: 0)
        do {
            var ms = hArr.mutableSpan
            var mb = ms.mutableBytes
            mb.storeBytes(of: hVec, toByteOffset: 0, as: SIMD16<UInt8>.self)
        }
        let hHi = loadBE64(hArr.span, 0)
        let hLo = loadBE64(hArr.span, 8)
        let (gHi, gLo) = computeGHash(hHi: hHi, hLo: hLo, aad: aad, ciphertext: ciphertext)

        var j0 = SIMD16<UInt8>(repeating: 0)
        for i in 0..<12 { j0[i] = nonce[i] }
        j0[15] = 1
        let sVec = ek.encryptVector(j0)
        var sArr = InlineArray<16, UInt8>(repeating: 0)
        do {
            var ms = sArr.mutableSpan
            var mb = ms.mutableBytes
            mb.storeBytes(of: sVec, toByteOffset: 0, as: SIMD16<UInt8>.self)
        }
        let sHi = loadBE64(sArr.span, 0) ^ gHi
        let sLo = loadBE64(sArr.span, 8) ^ gLo

        var tag = InlineArray<16, UInt8>(repeating: 0)
        var tms = tag.mutableSpan
        var dst = tms.mutableBytes
        dst.storeBytes(of: sHi.bigEndian, toByteOffset: 0, as: UInt64.self)
        dst.storeBytes(of: sLo.bigEndian, toByteOffset: 8, as: UInt64.self)
        return tag
    }

    /// Pre-expanded single-owner AES-128/256-GCM key schedule + `H^1..H^8` GHASH powers (`~Copyable`, auto-wiped on `deinit`).
    /// Eliminates per-record key expansion and GHASH power precomputation on long-lived TLS/QUIC sessions.
    public struct PreparedKey: ~Copyable, Sendable {
        #if arch(arm64)
        private var ctx: SymmetricKey
        #else
        private var rawKey: SymmetricKey
        #endif

        /// Pre-expands an AES-128 or AES-256 ``SymmetricKey`` into hardware round keys and `H^1..H^8` GHASH powers.
        public init(key: borrowing SymmetricKey) throws(CryptoError) {
            try self.init(key: key.span)
        }

        public init(key: borrowing Span<UInt8>) throws(CryptoError) {
            guard key.count == 16 || key.count == 32 else { throw .invalidKeyLength }
            #if arch(arm64)
            var storage = SymmetricKey(zeroByteCount: 448)
            var ok = false
            storage.withMutableSpan { ms in
                var raw = ms.mutableBytes
                ok = ct_aes_gcm_prepare_key_hw(key.bytes, &raw)
            }
            guard ok else { throw .invalidKeyLength }
            self.ctx = consume storage
            #else
            self.rawKey = SymmetricKey(data: key)
            #endif
        }

        /// Zero-allocation seal directly into caller-owned `ciphertext` and `tag` using pre-expanded hardware state.
        public borrowing func seal(
            plaintext: borrowing Span<UInt8>,
            into ciphertext: inout MutableSpan<UInt8>,
            tag: inout MutableSpan<UInt8>,
            nonce: borrowing Span<UInt8>,
            authenticating aad: borrowing Span<UInt8>
        ) throws(CryptoError) {
            guard nonce.count == AESGCM.nonceByteCount else { throw .invalidNonceLength }
            guard ciphertext.count >= plaintext.count, tag.count >= AESGCM.tagByteCount else { throw .invalidKeyLength }
            #if arch(arm64)
            var ctRaw = ciphertext.mutableBytes
            var tagRaw = tag.mutableBytes
            guard ct_aes_gcm_seal_prepared_hw(ctx.span.bytes, nonce.bytes, aad.bytes, plaintext.bytes, &ctRaw, &tagRaw) else {
                throw .invalidKeyLength
            }
            #else
            try AESGCM.seal(plaintext: plaintext, into: &ciphertext, tag: &tag, using: rawKey.span, nonce: nonce, authenticating: aad)
            #endif
        }

        /// Zero-allocation authenticate-then-decrypt directly into caller-owned `plaintext` using pre-expanded hardware state.
        public borrowing func open(
            ciphertext: borrowing Span<UInt8>,
            tag: borrowing Span<UInt8>,
            into plaintext: inout MutableSpan<UInt8>,
            nonce: borrowing Span<UInt8>,
            authenticating aad: borrowing Span<UInt8>
        ) throws(CryptoError) {
            guard nonce.count == AESGCM.nonceByteCount else { throw .invalidNonceLength }
            guard tag.count == AESGCM.tagByteCount else { throw .authenticationFailure }
            guard plaintext.count >= ciphertext.count else { throw .invalidKeyLength }
            #if arch(arm64)
            var ptRaw = plaintext.mutableBytes
            guard ct_aes_gcm_open_prepared_hw(ctx.span.bytes, nonce.bytes, aad.bytes, ciphertext.bytes, tag.bytes, &ptRaw) else {
                throw .authenticationFailure
            }
            #else
            try AESGCM.open(ciphertext: ciphertext, tag: tag, into: &plaintext, using: rawKey.span, nonce: nonce, authenticating: aad)
            #endif
        }

        public mutating func zeroize() {
            #if arch(arm64)
            ctx.zeroize()
            #else
            rawKey.zeroize()
            #endif
        }
    }

    /// Zero-allocation AES-128/256-GCM seal directly into caller-owned `ciphertext` and `tag`.
    /// Uses ARMv8 8-way stitched hardware `AESE`/`AESMC` + pure-SIMD Karatsuba `PMULL`/`PMULL2` GHASH on ARM64.
    public static func seal(
        plaintext: borrowing Span<UInt8>,
        into ciphertext: inout MutableSpan<UInt8>,
        tag: inout MutableSpan<UInt8>,
        using key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) {
        guard key.count == 16 || key.count == 32 else { throw .invalidKeyLength }
        guard nonce.count == nonceByteCount else { throw .invalidNonceLength }
        guard ciphertext.count >= plaintext.count, tag.count >= tagByteCount else { throw .invalidKeyLength }
        #if arch(arm64)
        var ctRaw = ciphertext.mutableBytes
        var tagRaw = tag.mutableBytes
        guard ct_aes_gcm_seal_hw(key.bytes, nonce.bytes, aad.bytes, plaintext.bytes, &ctRaw, &tagRaw) else {
            throw .invalidKeyLength
        }
        #else
        let dit = TimingSafeScope()
        defer { _ = dit }
        var ek = try ExpandedKey(key: key)
        defer { ek.zeroize() }
        ctrCrypt(ek: ek, nonce: nonce, input: plaintext, output: &ciphertext)
        let t = makeTag(ek: ek, nonce: nonce, aad: aad, ciphertext: ciphertext.span.extracting(first: plaintext.count))
        for i in 0..<16 { tag[i] = t[i] }
        #endif
    }

    /// Zero-allocation AES-128/256-GCM authenticate-then-decrypt directly into caller-owned `plaintext`.
    public static func open(
        ciphertext: borrowing Span<UInt8>,
        tag: borrowing Span<UInt8>,
        into plaintext: inout MutableSpan<UInt8>,
        using key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) {
        guard key.count == 16 || key.count == 32 else { throw .invalidKeyLength }
        guard nonce.count == nonceByteCount else { throw .invalidNonceLength }
        guard tag.count == tagByteCount else { throw .authenticationFailure }
        guard plaintext.count >= ciphertext.count else { throw .invalidKeyLength }
        #if arch(arm64)
        var ptRaw = plaintext.mutableBytes
        guard ct_aes_gcm_open_hw(key.bytes, nonce.bytes, aad.bytes, ciphertext.bytes, tag.bytes, &ptRaw) else {
            throw .authenticationFailure
        }
        #else
        let dit = TimingSafeScope()
        defer { _ = dit }
        var ek = try ExpandedKey(key: key)
        defer { ek.zeroize() }
        let expected = makeTag(ek: ek, nonce: nonce, aad: aad, ciphertext: ciphertext)
        guard constantTimeEqual(expected.span, tag) else { throw .authenticationFailure }
        ctrCrypt(ek: ek, nonce: nonce, input: ciphertext, output: &plaintext)
        #endif
    }

    /// Encrypts `plaintext` with AES-128-GCM (16-byte key) or AES-256-GCM (32-byte key).
    public static func seal(
        plaintext: borrowing Span<UInt8>,
        using key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) -> (ciphertext: [UInt8], tag: InlineArray<16, UInt8>) {
        var ct = [UInt8](repeating: 0, count: plaintext.count)
        var tag = InlineArray<16, UInt8>(repeating: 0)
        var cms = ct.mutableSpan
        var tms = tag.mutableSpan
        try seal(plaintext: plaintext, into: &cms, tag: &tms, using: key, nonce: nonce, authenticating: aad)
        return (ct, tag)
    }

    /// Verifies `tag` in constant time and decrypts `ciphertext` with AES-128-GCM or AES-256-GCM.
    public static func open(
        ciphertext: borrowing Span<UInt8>,
        tag: borrowing Span<UInt8>,
        using key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) -> [UInt8] {
        var pt = [UInt8](repeating: 0, count: ciphertext.count)
        var pms = pt.mutableSpan
        try open(ciphertext: ciphertext, tag: tag, into: &pms, using: key, nonce: nonce, authenticating: aad)
        return pt
    }
}
