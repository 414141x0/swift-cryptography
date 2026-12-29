// AEAD.swift — SIMD-accelerated ChaCha20-Poly1305 (RFC 8439) and
// zero-table constant-time AES-128-GCM / AES-256-GCM (NIST SP 800-38D).
// Executed under Apple Silicon hardware DIT (`TimingSafeScope`), zero unsafe, zero lookup tables.

// MARK: - ChaCha20-Poly1305 (RFC 8439, NEON SIMD4<UInt32>)

/// RFC 8439 ChaCha20-Poly1305 AEAD using 4-wide `SIMD4<UInt32>` NEON row quarter-rounds
/// and constant-time radix-2^26 Poly1305 authentication.
public enum ChaCha20Poly1305 {
    /// Required key size in bytes (32 bytes / 256 bits).
    public static let keyByteCount = 32
    /// Required nonce size in bytes (12 bytes / 96 bits).
    public static let nonceByteCount = 12
    /// Authentication tag size in bytes (16 bytes / 128 bits).
    public static let tagByteCount = 16

    @inline(always)
    private static func loadLE32(_ s: borrowing Span<UInt8>, _ offset: Int) -> UInt32 {
        UInt32(s[offset])
            | (UInt32(s[offset &+ 1]) << 8)
            | (UInt32(s[offset &+ 2]) << 16)
            | (UInt32(s[offset &+ 3]) << 24)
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
            // Column round (4 columns in parallel across SIMD4 lanes)
            quarterRoundRows()
            // Rotate rows for diagonal round
            r1 = SIMD4(r1[1], r1[2], r1[3], r1[0])
            r2 = SIMD4(r2[2], r2[3], r2[0], r2[1])
            r3 = SIMD4(r3[3], r3[0], r3[1], r3[2])
            // Diagonal round
            quarterRoundRows()
            // Un-rotate rows
            r1 = SIMD4(r1[3], r1[0], r1[1], r1[2])
            r2 = SIMD4(r2[2], r2[3], r2[0], r2[1])
            r3 = SIMD4(r3[1], r3[2], r3[3], r3[0])
        }

        r0 &+= r0Init; r1 &+= r1Init; r2 &+= r2Init; r3 &+= r3Init

        @inline(always)
        func storeRow(_ row: SIMD4<UInt32>, at base: Int) {
            for lane in 0..<4 {
                let w = row[lane]
                let p = base &+ lane &* 4
                out[p] = UInt8(truncatingIfNeeded: w)
                out[p &+ 1] = UInt8(truncatingIfNeeded: w &>> 8)
                out[p &+ 2] = UInt8(truncatingIfNeeded: w &>> 16)
                out[p &+ 3] = UInt8(truncatingIfNeeded: w &>> 24)
            }
        }
        storeRow(r0, at: 0)
        storeRow(r1, at: 16)
        storeRow(r2, at: 32)
        storeRow(r3, at: 48)
    }

    private static func xorKeystream(
        key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        initialCounter: UInt32,
        input: borrowing Span<UInt8>,
        output: inout MutableSpan<UInt8>
    ) {
        var ks = InlineArray<64, UInt8>(repeating: 0)
        var counter = initialCounter
        var pos = 0
        while pos < input.count {
            block(key: key, counter: counter, nonce: nonce, into: &ks)
            counter &+= 1
            let n = min(64, input.count &- pos)
            for i in 0..<n { output[pos &+ i] = input[pos &+ i] ^ ks[i] }
            pos &+= n
        }
        var kms = ks.mutableSpan
        secureZero(&kms)
    }

    // MARK: Constant-Time Poly1305 (Radix 2^26, RFC 8439)

    private struct Poly1305 {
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

            let mask = (g4 &>> 31) &- 1 // all-1s if h >= 2^130 - 5 else 0
            h0 = (h0 & ~mask) | (g0 & mask)
            h1 = (h1 & ~mask) | (g1 & mask)
            h2 = (h2 & ~mask) | (g2 & mask)
            h3 = (h3 & ~mask) | (g3 & mask)

            let f0 = UInt64((h0 | (h1 &<< 26))) &+ UInt64(s[0])
            let f1 = UInt64(((h1 &>> 6) | (h2 &<< 20))) &+ UInt64(s[1]) &+ (f0 &>> 32)
            let f2 = UInt64(((h2 &>> 12) | (h3 &<< 14))) &+ UInt64(s[2]) &+ (f1 &>> 32)
            let f3 = UInt64(((h3 &>> 18) | (h4 &<< 8))) &+ UInt64(s[3]) &+ (f2 &>> 32)

            var tag = InlineArray<16, UInt8>(repeating: 0)
            let words: InlineArray<4, UInt32> = [
                UInt32(truncatingIfNeeded: f0),
                UInt32(truncatingIfNeeded: f1),
                UInt32(truncatingIfNeeded: f2),
                UInt32(truncatingIfNeeded: f3),
            ]
            for i in 0..<4 {
                let w = words[i]
                tag[i &* 4] = UInt8(truncatingIfNeeded: w)
                tag[i &* 4 &+ 1] = UInt8(truncatingIfNeeded: w &>> 8)
                tag[i &* 4 &+ 2] = UInt8(truncatingIfNeeded: w &>> 16)
                tag[i &* 4 &+ 3] = UInt8(truncatingIfNeeded: w &>> 24)
            }
            return tag
        }
    }

    /// Encrypts `plaintext` and computes a 16-byte Poly1305 tag under hardware DIT.
    public static func seal(
        plaintext: borrowing Span<UInt8>,
        using key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) -> (ciphertext: [UInt8], tag: InlineArray<16, UInt8>) {
        guard key.count == keyByteCount else { throw .invalidKeyLength }
        guard nonce.count == nonceByteCount else { throw .invalidNonceLength }
        let dit = TimingSafeScope()
        defer { _ = dit }

        var otk = InlineArray<64, UInt8>(repeating: 0)
        block(key: key, counter: 0, nonce: nonce, into: &otk)

        var ciphertext = [UInt8](repeating: 0, count: plaintext.count)
        var cms = ciphertext.mutableSpan
        xorKeystream(key: key, nonce: nonce, initialCounter: 1, input: plaintext, output: &cms)

        var poly = Poly1305(oneTimeKey: otk.span.extracting(first: 32))
        var oms = otk.mutableSpan
        secureZero(&oms)
        poly.updatePadded(aad)
        poly.updatePadded(ciphertext.span)
        let tag = poly.finish(aadLen: aad.count, cipherLen: ciphertext.count)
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
        guard key.count == keyByteCount else { throw .invalidKeyLength }
        guard nonce.count == nonceByteCount else { throw .invalidNonceLength }
        guard tag.count == tagByteCount else { throw .authenticationFailure }
        let dit = TimingSafeScope()
        defer { _ = dit }

        var otk = InlineArray<64, UInt8>(repeating: 0)
        block(key: key, counter: 0, nonce: nonce, into: &otk)

        var poly = Poly1305(oneTimeKey: otk.span.extracting(first: 32))
        var oms = otk.mutableSpan
        secureZero(&oms)
        poly.updatePadded(aad)
        poly.updatePadded(ciphertext)
        let expected = poly.finish(aadLen: aad.count, cipherLen: ciphertext.count)
        guard constantTimeEqual(expected.span, tag) else { throw .authenticationFailure }

        var plaintext = [UInt8](repeating: 0, count: ciphertext.count)
        var pms = plaintext.mutableSpan
        xorKeystream(key: key, nonce: nonce, initialCounter: 1, input: ciphertext, output: &pms)
        return plaintext
    }
}

// MARK: - Constant-Time Zero-Table AES-128-GCM & AES-256-GCM (NIST SP 800-38D)

/// Zero-lookup-table, constant-time AES-128-GCM and AES-256-GCM AEAD.
///
/// Computes the AES SubBytes S-box algebraically via constant-time Fermat inversion in `GF(2^8)`
/// (zero memory tables, immune to cache-timing attacks) and runs branchless GHASH over `GF(2^128)`
/// inside an Apple Silicon hardware DIT ``TimingSafeScope``.
public enum AESGCM {
    public static let nonceByteCount = 12
    public static let tagByteCount = 16

    /// Constant-time `GF(2^8)` multiplication modulo `x^8 + x^4 + x^3 + x + 1` (0x11B).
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
    private static func gfSq(_ a: UInt8) -> UInt8 { gfMul(a, a) }

    /// Constant-time AES S-box via `a^254` in `GF(2^8)` + affine transform (zero lookup tables!).
    @inline(always)
    private static func sbox(_ x: UInt8) -> UInt8 {
        // Addition chain for x^254 in GF(2^8) (11 multiplications/squarings, 0 branches, 0 tables)
        let x2 = gfSq(x)
        let x3 = gfMul(x2, x)
        let x6 = gfSq(x3)
        let x12 = gfSq(x6)
        let x14 = gfMul(x12, x2)
        let x15 = gfMul(x14, x)
        let x30 = gfSq(x15)
        let x60 = gfSq(x30)
        let x120 = gfSq(x60)
        let x240 = gfSq(x120)
        let inv = gfMul(x240, x14)

        let b0 = inv
        let b1 = (inv &<< 1) | (inv &>> 7)
        let b2 = (inv &<< 2) | (inv &>> 6)
        let b3 = (inv &<< 3) | (inv &>> 5)
        let b4 = (inv &<< 4) | (inv &>> 4)
        return b0 ^ b1 ^ b2 ^ b3 ^ b4 ^ 0x63
    }

    @inline(always)
    private static func xtime(_ a: UInt8) -> UInt8 {
        (a &<< 1) ^ (0x1B & (0 &- (a &>> 7)))
    }

    private struct ExpandedKey: ~Copyable {
        var roundKeys = InlineArray<240, UInt8>(repeating: 0)
        let rounds: Int

        init(key: borrowing Span<UInt8>) throws(CryptoError) {
            guard key.count == 16 || key.count == 32 else { throw .invalidKeyLength }
            let nk = key.count / 4
            let nr = nk &+ 6
            self.rounds = nr
            for i in 0..<key.count { roundKeys[i] = key[i] }

            var rcon: UInt8 = 1
            var bytesGen = key.count
            let totalBytes = (nr &+ 1) &* 16
            var tmp = InlineArray<4, UInt8>(repeating: 0)

            while bytesGen < totalBytes {
                for i in 0..<4 { tmp[i] = roundKeys[bytesGen &- 4 &+ i] }
                let wordIdx = bytesGen / 4
                if wordIdx % nk == 0 {
                    let t0 = tmp[0]
                    tmp[0] = AESGCM.sbox(tmp[1]) ^ rcon
                    tmp[1] = AESGCM.sbox(tmp[2])
                    tmp[2] = AESGCM.sbox(tmp[3])
                    tmp[3] = AESGCM.sbox(t0)
                    rcon = AESGCM.xtime(rcon)
                } else if nk > 6 && wordIdx % nk == 4 {
                    for i in 0..<4 { tmp[i] = AESGCM.sbox(tmp[i]) }
                }
                for i in 0..<4 {
                    roundKeys[bytesGen &+ i] = roundKeys[bytesGen &- key.count &+ i] ^ tmp[i]
                }
                bytesGen &+= 4
            }
        }

        func encryptBlock(_ input: InlineArray<16, UInt8>) -> InlineArray<16, UInt8> {
            var s = input
            let rkRaw = roundKeys.span.bytes
            @inline(__always)
            func xorRoundKey(_ state: inout InlineArray<16, UInt8>, _ byteOffset: Int) {
                var ms = state.mutableSpan
                var dst = ms.mutableBytes
                let v = dst.bytes.load(fromByteOffset: 0, as: SIMD16<UInt8>.self) ^ rkRaw.load(fromByteOffset: byteOffset, as: SIMD16<UInt8>.self)
                dst.storeBytes(of: v, toByteOffset: 0, as: SIMD16<UInt8>.self)
            }

            xorRoundKey(&s, 0)

            for r in 1...rounds {
                for i in 0..<16 { s[i] = AESGCM.sbox(s[i]) }

                // ShiftRows
                let t1 = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t1
                let t2 = s[2]; s[2] = s[10]; s[10] = t2
                let t6 = s[6]; s[6] = s[14]; s[14] = t6
                let t3 = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t3

                if r < rounds {
                    for col in 0..<4 {
                        let p = col &* 4
                        let a0 = s[p], a1 = s[p &+ 1], a2 = s[p &+ 2], a3 = s[p &+ 3]
                        let t = a0 ^ a1 ^ a2 ^ a3
                        s[p] ^= t ^ AESGCM.xtime(a0 ^ a1)
                        s[p &+ 1] ^= t ^ AESGCM.xtime(a1 ^ a2)
                        s[p &+ 2] ^= t ^ AESGCM.xtime(a2 ^ a3)
                        s[p &+ 3] ^= t ^ AESGCM.xtime(a3 ^ a0)
                    }
                }
                xorRoundKey(&s, r &* 16)
            }
            return s
        }

        mutating func wipe() {
            var ms = roundKeys.mutableSpan
            secureZero(&ms)
        }
    }

    // MARK: Constant-Time GHASH over GF(2^128)

    @inline(always)
    private static func loadBE64(_ s: borrowing Span<UInt8>, _ off: Int) -> UInt64 {
        (UInt64(s[off]) << 56) | (UInt64(s[off &+ 1]) << 48) | (UInt64(s[off &+ 2]) << 40) | (UInt64(s[off &+ 3]) << 32)
            | (UInt64(s[off &+ 4]) << 24) | (UInt64(s[off &+ 5]) << 16) | (UInt64(s[off &+ 6]) << 8) | UInt64(s[off &+ 7])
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
        var ctrBlock = InlineArray<16, UInt8>(repeating: 0)
        for i in 0..<12 { ctrBlock[i] = nonce[i] }
        var counter: UInt32 = 2
        var pos = 0
        while pos < input.count {
            ctrBlock[12] = UInt8(truncatingIfNeeded: counter &>> 24)
            ctrBlock[13] = UInt8(truncatingIfNeeded: counter &>> 16)
            ctrBlock[14] = UInt8(truncatingIfNeeded: counter &>> 8)
            ctrBlock[15] = UInt8(truncatingIfNeeded: counter)
            let ks = ek.encryptBlock(ctrBlock)
            let n = min(16, input.count &- pos)
            for i in 0..<n { output[pos &+ i] = input[pos &+ i] ^ ks[i] }
            pos &+= n
            counter &+= 1
        }
    }

    private static func makeTag(
        ek: borrowing ExpandedKey,
        nonce: borrowing Span<UInt8>,
        aad: borrowing Span<UInt8>,
        ciphertext: borrowing Span<UInt8>
    ) -> InlineArray<16, UInt8> {
        let zeroBlock = InlineArray<16, UInt8>(repeating: 0)
        let hBlock = ek.encryptBlock(zeroBlock)
        let hHi = loadBE64(hBlock.span, 0)
        let hLo = loadBE64(hBlock.span, 8)
        let (gHi, gLo) = computeGHash(hHi: hHi, hLo: hLo, aad: aad, ciphertext: ciphertext)

        var j0 = InlineArray<16, UInt8>(repeating: 0)
        for i in 0..<12 { j0[i] = nonce[i] }
        j0[15] = 1
        let sBlock = ek.encryptBlock(j0)
        let sHi = loadBE64(sBlock.span, 0) ^ gHi
        let sLo = loadBE64(sBlock.span, 8) ^ gLo

        var tag = InlineArray<16, UInt8>(repeating: 0)
        for i in 0..<8 {
            tag[i] = UInt8(truncatingIfNeeded: sHi &>> UInt64(56 &- i &* 8))
            tag[8 &+ i] = UInt8(truncatingIfNeeded: sLo &>> UInt64(56 &- i &* 8))
        }
        return tag
    }

    /// Encrypts `plaintext` with AES-128-GCM (16-byte key) or AES-256-GCM (32-byte key).
    public static func seal(
        plaintext: borrowing Span<UInt8>,
        using key: borrowing Span<UInt8>,
        nonce: borrowing Span<UInt8>,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) -> (ciphertext: [UInt8], tag: InlineArray<16, UInt8>) {
        guard nonce.count == nonceByteCount else { throw .invalidNonceLength }
        let dit = TimingSafeScope()
        defer { _ = dit }
        var ek = try ExpandedKey(key: key)
        var ct = [UInt8](repeating: 0, count: plaintext.count)
        var ms = ct.mutableSpan
        ctrCrypt(ek: ek, nonce: nonce, input: plaintext, output: &ms)
        let tag = makeTag(ek: ek, nonce: nonce, aad: aad, ciphertext: ct.span)
        ek.wipe()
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
        guard nonce.count == nonceByteCount else { throw .invalidNonceLength }
        guard tag.count == tagByteCount else { throw .authenticationFailure }
        let dit = TimingSafeScope()
        defer { _ = dit }
        var ek = try ExpandedKey(key: key)
        let expected = makeTag(ek: ek, nonce: nonce, aad: aad, ciphertext: ciphertext)
        guard constantTimeEqual(expected.span, tag) else {
            ek.wipe()
            throw .authenticationFailure
        }
        var pt = [UInt8](repeating: 0, count: ciphertext.count)
        var ms = pt.mutableSpan
        ctrCrypt(ek: ek, nonce: nonce, input: ciphertext, output: &ms)
        ek.wipe()
        return pt
    }
}
