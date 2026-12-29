// X25519.swift — Constant-time RFC 7748 X25519 Key Agreement & RFC 8032 Ed25519 Sign/Verify
// over 4-limb radix-2^64 GF(2^255 - 19) arithmetic (2^256 == 38 mod p) with zero-umulh reduction and Apple Silicon DIT.

// MARK: - GF(2^255 - 19) 4-Limb Radix-2^64 Field Arithmetic (v0..v3 in ARM64 GPRs, zero-umulh reduction)

/// Constant-time element of `GF(2^255 - 19)` stored as four 64-bit little-endian limbs in `[0, 2^256)`.
///
/// Exploits `2^256 == 38 mod (2^255 - 19)` with:
/// - **32-byte register-only ABI** (`x0..x3`, zero stack-pointer passing)
/// - **10-`umulh`** symmetric `squared()` and **16-`umulh`** `*`
/// - **Zero-`umulh`** shift-add `38 * H = (H << 5) + (H << 2) + (H << 1)` reduction to avoid Apple Silicon's `umulh` throughput bottleneck
/// - **Zero conditional branches** (`UInt128` branchless carries and borrows throughout)
struct Field25519: Sendable {
    var v0: UInt64
    var v1: UInt64
    var v2: UInt64
    var v3: UInt64

    static let zero = Field25519(0, 0, 0, 0)
    static let one = Field25519(1, 0, 0, 0)

    /// Curve constant `d = -121665 / 121666 mod p` for Ed25519 (RFC 8032 §5.1).
    static let edwardsD = Field25519(
        0x75EB4DCA135978A3,
        0x00700A4D4141D8AB,
        0x8CC740797779E898,
        0x52036CEE2B6FFE73
    )

    /// `sqrt(-1) = 2^((p-1)/4) mod p` for Ed25519 point decompression (RFC 8032 §5.1).
    static let sqrtM1 = Field25519(
        0xC4EE1B274A0EA0B0,
        0x2F431806AD2FE478,
        0x2B4D00993DFBD7A7,
        0x2B8324804FC1DF0B
    )

    @inline(always)
    init(_ v0: UInt64, _ v1: UInt64, _ v2: UInt64, _ v3: UInt64) {
        self.v0 = v0; self.v1 = v1; self.v2 = v2; self.v3 = v3
    }

    @inline(always)
    static func fromBytes(_ s: borrowing Span<UInt8>) -> Field25519 {
        let raw = s.bytes
        return Field25519(
            UInt64(littleEndian: raw.load(fromByteOffset: 0, as: UInt64.self)),
            UInt64(littleEndian: raw.load(fromByteOffset: 8, as: UInt64.self)),
            UInt64(littleEndian: raw.load(fromByteOffset: 16, as: UInt64.self)),
            UInt64(littleEndian: raw.load(fromByteOffset: 24, as: UInt64.self)) & 0x7FFF_FFFF_FFFF_FFFF
        )
    }

    @inline(always)
    func toBytes() -> InlineArray<32, UInt8> {
        // Fold bit 255 into 19 -> guarantees value in [0, 2^255 + 18] (100% branchless UInt128 carry chain)
        let top = v3 &>> 63
        let s0 = UInt128(v0) &+ UInt128(top &* 19)
        let a0 = UInt64(truncatingIfNeeded: s0)
        let s1 = UInt128(v1) &+ (s0 &>> 64)
        let a1 = UInt64(truncatingIfNeeded: s1)
        let s2 = UInt128(v2) &+ (s1 &>> 64)
        let a2 = UInt64(truncatingIfNeeded: s2)
        let a3 = (v3 & 0x7FFF_FFFF_FFFF_FFFF) &+ UInt64(truncatingIfNeeded: s2 &>> 64)

        // Constant-time canonical reduction: a >= p iff (a + 19) >= 2^255
        let t0w = UInt128(a0) &+ 19
        let t0 = UInt64(truncatingIfNeeded: t0w)
        let t1w = UInt128(a1) &+ (t0w &>> 64)
        let t1 = UInt64(truncatingIfNeeded: t1w)
        let t2w = UInt128(a2) &+ (t1w &>> 64)
        let t2 = UInt64(truncatingIfNeeded: t2w)
        let t3 = a3 &+ UInt64(truncatingIfNeeded: t2w &>> 64)
        let mask = 0 &- (t3 &>> 63)

        let r0 = (t0 & mask) | (a0 & ~mask)
        let r1 = (t1 & mask) | (a1 & ~mask)
        let r2 = (t2 & mask) | (a2 & ~mask)
        let r3 = ((t3 & 0x7FFF_FFFF_FFFF_FFFF) & mask) | (a3 & ~mask)

        var out = InlineArray<32, UInt8>(repeating: 0)
        var ms = out.mutableSpan
        var dst = ms.mutableBytes
        dst.storeBytes(of: r0.littleEndian, toByteOffset: 0, as: UInt64.self)
        dst.storeBytes(of: r1.littleEndian, toByteOffset: 8, as: UInt64.self)
        dst.storeBytes(of: r2.littleEndian, toByteOffset: 16, as: UInt64.self)
        dst.storeBytes(of: r3.littleEndian, toByteOffset: 24, as: UInt64.self)
        return out
    }

    @inline(always)
    static func + (a: Field25519, b: Field25519) -> Field25519 {
        let s0 = UInt128(a.v0) &+ UInt128(b.v0)
        let s1 = UInt128(a.v1) &+ UInt128(b.v1) &+ (s0 &>> 64)
        let s2 = UInt128(a.v2) &+ UInt128(b.v2) &+ (s1 &>> 64)
        let s3 = UInt128(a.v3) &+ UInt128(b.v3) &+ (s2 &>> 64)
        let carry = (s3 &>> 64) &* 38

        let r0 = UInt128(UInt64(truncatingIfNeeded: s0)) &+ carry
        let r1 = UInt128(UInt64(truncatingIfNeeded: s1)) &+ (r0 &>> 64)
        let r2 = UInt128(UInt64(truncatingIfNeeded: s2)) &+ (r1 &>> 64)
        let r3 = UInt128(UInt64(truncatingIfNeeded: s3)) &+ (r2 &>> 64)
        let k3 = UInt64(truncatingIfNeeded: r3 &>> 64) &* 38
        return Field25519(
            UInt64(truncatingIfNeeded: r0) &+ k3,
            UInt64(truncatingIfNeeded: r1),
            UInt64(truncatingIfNeeded: r2),
            UInt64(truncatingIfNeeded: r3)
        )
    }

    @inline(always)
    static func - (a: Field25519, b: Field25519) -> Field25519 {
        let d0 = UInt128(a.v0) &- UInt128(b.v0)
        let d1 = UInt128(a.v1) &- UInt128(b.v1) &- (d0 &>> 127)
        let d2 = UInt128(a.v2) &- UInt128(b.v2) &- (d1 &>> 127)
        let d3 = UInt128(a.v3) &- UInt128(b.v3) &- (d2 &>> 127)
        let borrow = (d3 &>> 127) &* 38

        let r0 = UInt128(UInt64(truncatingIfNeeded: d0)) &- borrow
        let r1 = UInt128(UInt64(truncatingIfNeeded: d1)) &- (r0 &>> 127)
        let r2 = UInt128(UInt64(truncatingIfNeeded: d2)) &- (r1 &>> 127)
        let r3 = UInt128(UInt64(truncatingIfNeeded: d3)) &- (r2 &>> 127)
        let k3 = UInt64(truncatingIfNeeded: r3 &>> 127) &* 38
        return Field25519(
            UInt64(truncatingIfNeeded: r0) &- k3,
            UInt64(truncatingIfNeeded: r1),
            UInt64(truncatingIfNeeded: r2),
            UInt64(truncatingIfNeeded: r3)
        )
    }

    /// Reduces a 512-bit product `(t0..t7)` modulo `2^255 - 19` using `2^256 == 38 mod p` (0 branches).
    @inline(always)
    private static func reduce512(
        _ t0: UInt64, _ t1: UInt64, _ t2: UInt64, _ t3: UInt64,
        _ t4: UInt64, _ t5: UInt64, _ t6: UInt64, _ t7: UInt64
    ) -> Field25519 {
        let u0 = UInt128(t0) &+ UInt128(t4) &* 38
        let r0 = UInt64(truncatingIfNeeded: u0)
        let u1 = UInt128(t1) &+ UInt128(t5) &* 38 &+ (u0 &>> 64)
        let r1 = UInt64(truncatingIfNeeded: u1)
        let u2 = UInt128(t2) &+ UInt128(t6) &* 38 &+ (u1 &>> 64)
        let r2 = UInt64(truncatingIfNeeded: u2)
        let u3 = UInt128(t3) &+ UInt128(t7) &* 38 &+ (u2 &>> 64)
        let r3 = UInt64(truncatingIfNeeded: u3)
        let c = (u3 &>> 64) &* 38

        let f0 = UInt128(r0) &+ c
        let f1 = UInt128(r1) &+ (f0 &>> 64)
        let f2 = UInt128(r2) &+ (f1 &>> 64)
        let f3 = UInt128(r3) &+ (f2 &>> 64)
        let k3 = UInt64(truncatingIfNeeded: f3 &>> 64) &* 38
        return Field25519(
            UInt64(truncatingIfNeeded: f0) &+ k3,
            UInt64(truncatingIfNeeded: f1),
            UInt64(truncatingIfNeeded: f2),
            UInt64(truncatingIfNeeded: f3)
        )
    }

    /// Dedicated 10-multiply symmetric 256-bit squaring modulo `2^255 - 19`.
    func squared() -> Field25519 {
        let a0 = UInt128(v0), a1 = UInt128(v1), a2 = UInt128(v2), a3 = UInt128(v3)
        // Off-diagonal cross products (6 multiplies)
        var p = a0 &* a1
        let m1 = UInt64(truncatingIfNeeded: p)
        p = a0 &* a2 &+ (p &>> 64)
        let m2 = UInt64(truncatingIfNeeded: p)
        p = a0 &* a3 &+ (p &>> 64)
        var m3 = UInt64(truncatingIfNeeded: p)
        var m4 = UInt64(truncatingIfNeeded: p &>> 64)

        p = a1 &* a2 &+ UInt128(m3)
        m3 = UInt64(truncatingIfNeeded: p)
        p = a1 &* a3 &+ UInt128(m4) &+ (p &>> 64)
        m4 = UInt64(truncatingIfNeeded: p)
        var m5 = UInt64(truncatingIfNeeded: p &>> 64)

        p = a2 &* a3 &+ UInt128(m5)
        m5 = UInt64(truncatingIfNeeded: p)
        let m6 = UInt64(truncatingIfNeeded: p &>> 64)

        // Double cross terms (shift left by 1 bit) and add diagonal squares (4 multiplies)
        let t7c = m6 &>> 63
        let d6 = (m6 &<< 1) | (m5 &>> 63)
        let d5 = (m5 &<< 1) | (m4 &>> 63)
        let d4 = (m4 &<< 1) | (m3 &>> 63)
        let d3 = (m3 &<< 1) | (m2 &>> 63)
        let d2 = (m2 &<< 1) | (m1 &>> 63)
        let d1 = m1 &<< 1

        let s0 = a0 &* a0
        let t0 = UInt64(truncatingIfNeeded: s0)
        let u1 = UInt128(d1) &+ (s0 &>> 64)
        let t1 = UInt64(truncatingIfNeeded: u1)
        let s1 = a1 &* a1
        let u2 = UInt128(d2) &+ UInt128(UInt64(truncatingIfNeeded: s1)) &+ (u1 &>> 64)
        let t2 = UInt64(truncatingIfNeeded: u2)
        let u3 = UInt128(d3) &+ (s1 &>> 64) &+ (u2 &>> 64)
        let t3 = UInt64(truncatingIfNeeded: u3)
        let s2 = a2 &* a2
        let u4 = UInt128(d4) &+ UInt128(UInt64(truncatingIfNeeded: s2)) &+ (u3 &>> 64)
        let t4 = UInt64(truncatingIfNeeded: u4)
        let u5 = UInt128(d5) &+ (s2 &>> 64) &+ (u4 &>> 64)
        let t5 = UInt64(truncatingIfNeeded: u5)
        let s3 = a3 &* a3
        let u6 = UInt128(d6) &+ UInt128(UInt64(truncatingIfNeeded: s3)) &+ (u5 &>> 64)
        let t6 = UInt64(truncatingIfNeeded: u6)
        let t7 = t7c &+ UInt64(truncatingIfNeeded: (s3 &>> 64) &+ (u6 &>> 64))

        return Field25519.reduce512(t0, t1, t2, t3, t4, t5, t6, t7)
    }

    /// 16-multiply 4-limb multiplication modulo `2^255 - 19`.
    static func * (a: Field25519, b: Field25519) -> Field25519 {
        let b0 = UInt128(b.v0), b1 = UInt128(b.v1), b2 = UInt128(b.v2), b3 = UInt128(b.v3)
        // Row 0
        let a0 = UInt128(a.v0)
        var p = a0 &* b0; let t0 = UInt64(truncatingIfNeeded: p)
        p = a0 &* b1 &+ (p &>> 64); var t1 = UInt64(truncatingIfNeeded: p)
        p = a0 &* b2 &+ (p &>> 64); var t2 = UInt64(truncatingIfNeeded: p)
        p = a0 &* b3 &+ (p &>> 64); var t3 = UInt64(truncatingIfNeeded: p)
        var t4 = UInt64(truncatingIfNeeded: p &>> 64)

        // Row 1
        let a1 = UInt128(a.v1)
        p = a1 &* b0 &+ UInt128(t1); t1 = UInt64(truncatingIfNeeded: p)
        p = a1 &* b1 &+ UInt128(t2) &+ (p &>> 64); t2 = UInt64(truncatingIfNeeded: p)
        p = a1 &* b2 &+ UInt128(t3) &+ (p &>> 64); t3 = UInt64(truncatingIfNeeded: p)
        p = a1 &* b3 &+ UInt128(t4) &+ (p &>> 64); t4 = UInt64(truncatingIfNeeded: p)
        var t5 = UInt64(truncatingIfNeeded: p &>> 64)

        // Row 2
        let a2 = UInt128(a.v2)
        p = a2 &* b0 &+ UInt128(t2); t2 = UInt64(truncatingIfNeeded: p)
        p = a2 &* b1 &+ UInt128(t3) &+ (p &>> 64); t3 = UInt64(truncatingIfNeeded: p)
        p = a2 &* b2 &+ UInt128(t4) &+ (p &>> 64); t4 = UInt64(truncatingIfNeeded: p)
        p = a2 &* b3 &+ UInt128(t5) &+ (p &>> 64); t5 = UInt64(truncatingIfNeeded: p)
        var t6 = UInt64(truncatingIfNeeded: p &>> 64)

        // Row 3
        let a3 = UInt128(a.v3)
        p = a3 &* b0 &+ UInt128(t3); t3 = UInt64(truncatingIfNeeded: p)
        p = a3 &* b1 &+ UInt128(t4) &+ (p &>> 64); t4 = UInt64(truncatingIfNeeded: p)
        p = a3 &* b2 &+ UInt128(t5) &+ (p &>> 64); t5 = UInt64(truncatingIfNeeded: p)
        p = a3 &* b3 &+ UInt128(t6) &+ (p &>> 64); t6 = UInt64(truncatingIfNeeded: p)
        let t7 = UInt64(truncatingIfNeeded: p &>> 64)

        return reduce512(t0, t1, t2, t3, t4, t5, t6, t7)
    }

    @inline(always)
    func mul121666() -> Field25519 {
        let k = UInt128(121666)
        var p = UInt128(v0) &* k; let r0 = UInt64(truncatingIfNeeded: p)
        p = UInt128(v1) &* k &+ (p &>> 64); let r1 = UInt64(truncatingIfNeeded: p)
        p = UInt128(v2) &* k &+ (p &>> 64); let r2 = UInt64(truncatingIfNeeded: p)
        p = UInt128(v3) &* k &+ (p &>> 64); let r3 = UInt64(truncatingIfNeeded: p)
        let c = (p &>> 64) &* 38
        let f0 = UInt128(r0) &+ c
        let f1 = UInt128(r1) &+ (f0 &>> 64)
        let f2 = UInt128(r2) &+ (f1 &>> 64)
        let f3 = UInt128(r3) &+ (f2 &>> 64)
        let k3 = UInt64(truncatingIfNeeded: f3 &>> 64) &* 38
        return Field25519(
            UInt64(truncatingIfNeeded: f0) &+ k3,
            UInt64(truncatingIfNeeded: f1),
            UInt64(truncatingIfNeeded: f2),
            UInt64(truncatingIfNeeded: f3)
        )
    }

    func sq(_ n: Int = 1) -> Field25519 {
        var r = self
        for _ in 0..<n { r = r.squared() }
        return r
    }

    /// Computes `self^(p - 2) = self^(2^255 - 21) mod p` in constant time.
    func invert() -> Field25519 {
        let z2 = squared()
        let z9 = z2.sq(2) * self
        let z11 = z9 * z2
        let z2_5_0 = z11.squared() * z9
        let z2_10_0 = z2_5_0.sq(5) * z2_5_0
        let z2_20_0 = z2_10_0.sq(10) * z2_10_0
        let z2_40_0 = z2_20_0.sq(20) * z2_20_0
        let z2_50_0 = z2_40_0.sq(10) * z2_10_0
        let z2_100_0 = z2_50_0.sq(50) * z2_50_0
        let z2_200_0 = z2_100_0.sq(100) * z2_100_0
        let z2_250_0 = z2_200_0.sq(50) * z2_50_0
        return z2_250_0.sq(5) * z11
    }

    /// Computes `self^((p - 5) / 8) = self^(2^252 - 3) mod p` for Ed25519 point decompression.
    func pow22523() -> Field25519 {
        let z2 = squared()
        let z9 = z2.sq(2) * self
        let z11 = z9 * z2
        let z2_5_0 = z11.squared() * z9
        let z2_10_0 = z2_5_0.sq(5) * z2_5_0
        let z2_20_0 = z2_10_0.sq(10) * z2_10_0
        let z2_40_0 = z2_20_0.sq(20) * z2_20_0
        let z2_50_0 = z2_40_0.sq(10) * z2_10_0
        let z2_100_0 = z2_50_0.sq(50) * z2_50_0
        let z2_200_0 = z2_100_0.sq(100) * z2_100_0
        let z2_250_0 = z2_200_0.sq(50) * z2_50_0
        return z2_250_0.sq(2) * self
    }

    /// Constant-time conditional swap of `a` and `b` when `swapBit == 1`.
    @inline(always)
    static func cswap(_ swapBit: UInt64, _ a: inout Field25519, _ b: inout Field25519) {
        let mask = 0 &- (swapBit & 1)
        let x0 = mask & (a.v0 ^ b.v0); a.v0 ^= x0; b.v0 ^= x0
        let x1 = mask & (a.v1 ^ b.v1); a.v1 ^= x1; b.v1 ^= x1
        let x2 = mask & (a.v2 ^ b.v2); a.v2 ^= x2; b.v2 ^= x2
        let x3 = mask & (a.v3 ^ b.v3); a.v3 ^= x3; b.v3 ^= x3
    }

    func equals(_ other: Field25519) -> Bool {
        let a = toBytes()
        let b = other.toBytes()
        return constantTimeEqual(a.span, b.span)
    }
}

// MARK: - Curve25519.KeyAgreement (RFC 7748 X25519)

/// RFC 7748 X25519 elliptic-curve Diffie-Hellman executed inside hardware DIT (``TimingSafeScope``).
public enum Curve25519 {
    public enum KeyAgreement {
        /// A 32-byte X25519 public key.
        public struct PublicKey: Equatable, Hashable, Sendable {
            public let rawBytes: InlineArray<32, UInt8>

            public init(rawRepresentation bytes: borrowing Span<UInt8>) throws(CryptoError) {
                guard bytes.count == 32 else { throw .invalidKeyLength }
                var arr = InlineArray<32, UInt8>(repeating: 0)
                for i in 0..<32 { arr[i] = bytes[i] }
                self.rawBytes = arr
            }

            public init(_ rawBytes: InlineArray<32, UInt8>) {
                self.rawBytes = rawBytes
            }

            public var span: Span<UInt8> {
                @_lifetime(borrow self)
                get { rawBytes.span }
            }

            public static func == (lhs: Self, rhs: Self) -> Bool {
                constantTimeEqual(lhs.rawBytes.span, rhs.rawBytes.span)
            }

            public func hash(into hasher: inout Hasher) {
                for i in 0..<32 { hasher.combine(rawBytes[i]) }
            }
        }

        /// Single-owner X25519 private key automatically wiped via `memset_s` on `deinit`.
        public struct PrivateKey: ~Copyable, Sendable {
            private var secret: SymmetricKey

            /// Generates a fresh random X25519 private key using the kernel CSPRNG.
            public init() {
                self.secret = SymmetricKey(randomByteCount: 32)
            }

            /// Creates an X25519 private key from raw 32-byte scalar bytes.
            public init(rawRepresentation bytes: borrowing Span<UInt8>) throws(CryptoError) {
                guard bytes.count == 32 else { throw .invalidKeyLength }
                self.secret = SymmetricKey(data: bytes)
            }

            /// Derives the corresponding 32-byte X25519 public key (`scalarMult(k, basepoint = 9)`).
            public var publicKey: PublicKey {
                var base = InlineArray<32, UInt8>(repeating: 0)
                base[0] = 9
                return PublicKey(KeyAgreement.scalarMult(scalar: secret.span, uCoord: base.span))
            }

            /// Computes the RFC 7748 shared secret with `peerPublicKey`, rejecting all-zero low-order outputs.
            public borrowing func sharedSecretFromKeyAgreement(with peerPublicKey: PublicKey) throws(CryptoError) -> SharedSecret {
                var raw = KeyAgreement.scalarMult(scalar: secret.span, uCoord: peerPublicKey.span)
                var acc: UInt8 = 0
                for i in 0..<32 { acc |= raw[i] }
                guard acc != 0 else {
                    var rms = raw.mutableSpan; secureZero(&rms)
                    throw .invalidKeyMaterial
                }
                let ss = SharedSecret(copying: raw.span)
                var rms = raw.mutableSpan; secureZero(&rms)
                return ss
            }

            /// Explicitly overwrites the private key bytes in place via `memset_s`.
            public mutating func zeroize() {
                secret.zeroize()
            }
        }

        /// Constant-time RFC 7748 Montgomery ladder (`X25519(k, u)`) accelerated with
        /// 2-way parallel NEON `SIMD2<UInt32>`/`SIMD2<UInt64>` (`umull.2d`/`umlal.2d`) radix-2^25.5 arithmetic.
        public static func scalarMult(scalar: borrowing Span<UInt8>, uCoord: borrowing Span<UInt8>) -> InlineArray<32, UInt8> {
            let dit = TimingSafeScope()
            defer { _ = dit }

            var k = InlineArray<32, UInt8>(repeating: 0)
            for i in 0..<32 { k[i] = scalar[i] }
            k[0] &= 248
            k[31] &= 127
            k[31] |= 64

            var u = InlineArray<32, UInt8>(repeating: 0)
            for i in 0..<32 { u[i] = uCoord[i] }
            u[31] &= 127

            let x1Lane = Field25519x2.fromBytes(u.span) // lane 0 = x1, lane 1 = x1
            var x = Field25519x2.pack(oneInLane0And: x1Lane) // (x2 = 1, x3 = x1)
            var z = Field25519x2.packZeroOne()               // (z2 = 0, z3 = 1)
            var swap: UInt32 = 0

            var t = 254
            while t >= 0 {
                let kt = UInt32((k[t &>> 3] &>> (t & 7)) & 1)
                swap ^= kt
                x.cswapLanes(swap)
                z.cswapLanes(swap)
                swap = kt

                // (a, c) = (x2 + z2, x3 + z3); (b, d) = (x2 - z2, x3 - z3)
                let ac = x + z
                let bd = x - z
                // AB = (a, b), DC = (d, c)
                let ab = Field25519x2.zipLo(ac, bd)
                let dc = Field25519x2.zipHi(bd, ac)

                // Pair 1: (aa, bb) = (a^2, b^2) and Pair 2: (da, cb) = (d*a, c*b)
                let aabb = ab.squared()
                let dacb = dc * ab

                // Pair 3: (x3_new, z3a) = ((da + cb)^2, (da - cb)^2)
                let da2 = dacb.splatLo()
                let cb2 = dacb.splatHi()
                let sumDiff = Field25519x2.zipLo(da2 + cb2, da2 - cb2)
                let x3z3a = sumDiff.squared()

                // Compute e = aa - bb and bb + 121666*e (in lane 0)
                let aa2 = aabb.splatLo()
                let bb2 = aabb.splatHi()
                let ee = aa2 - bb2
                let bbE121666 = Field25519x2.bbPlusMul121666(bb: bb2, e: ee)

                // Pair 4: (x2_new, z3_new) = (aa, z3a) * (bb, x1)
                let x2z3 = Field25519x2.zipLoHi(aabb, x3z3a) * Field25519x2.zipHiLo(aabb, x1Lane)
                // Pair 5: (z2_new, _) = (e, _) * (bb + 121666*e, _)
                let z2Pair = ee * bbE121666

                // Reassemble X = (x2_new, x3_new) and Z = (z2_new, z3_new)
                x = Field25519x2.zipLo(x2z3, x3z3a)
                z = Field25519x2.zipLoHi(z2Pair, x2z3)
                t &-= 1
            }

            x.cswapLanes(swap)
            z.cswapLanes(swap)

            var kms = k.mutableSpan
            secureZero(&kms)

            let x2Final = x.lane0ToField25519()
            let z2Final = z.lane0ToField25519()
            return (x2Final * z2Final.invert()).toBytes()
        }
    }
}

// MARK: - 2-Way Parallel NEON Radix-2^25.5 GF(2^255 - 19) Engine (Field25519x2)

/// Two independent `GF(2^255 - 19)` elements packed lane-by-lane in 10 × `SIMD2<UInt32>`
/// (alternating 26/25-bit radix-2^25.5 limbs).
///
/// Every widening multiply-accumulate compiles directly to ARM64 NEON `umull.2d` / `umlal.2d`
/// (up to 4 instructions / 8 widening MACs per cycle on Apple Silicon), executing paired Montgomery
/// ladder steps (`(a^2, b^2)`, `(d*a, c*b)`, `((da+cb)^2, (da-cb)^2)`, `(aa*bb, x1*(da-cb)^2)`) in parallel.
private struct Field25519x2 {
    var h0: SIMD2<UInt32>
    var h1: SIMD2<UInt32>
    var h2: SIMD2<UInt32>
    var h3: SIMD2<UInt32>
    var h4: SIMD2<UInt32>
    var h5: SIMD2<UInt32>
    var h6: SIMD2<UInt32>
    var h7: SIMD2<UInt32>
    var h8: SIMD2<UInt32>
    var h9: SIMD2<UInt32>

    @inline(always) private static var mask26: SIMD2<UInt64> { SIMD2(repeating: 0x03FF_FFFF) }
    @inline(always) private static var mask25: SIMD2<UInt64> { SIMD2(repeating: 0x01FF_FFFF) }
    // 2 * p in 10-limb radix-2^25.5 (computed properties avoid Swift global swift_once checks in hot loop)
    @inline(always) private static var twoP0: SIMD2<UInt32> { SIMD2(repeating: 0x07FF_FFDA) }
    @inline(always) private static var twoPEven: SIMD2<UInt32> { SIMD2(repeating: 0x07FF_FFFE) }
    @inline(always) private static var twoPOdd: SIMD2<UInt32> { SIMD2(repeating: 0x03FF_FFFE) }

    @inline(always)
    init(
        _ h0: SIMD2<UInt32>, _ h1: SIMD2<UInt32>, _ h2: SIMD2<UInt32>, _ h3: SIMD2<UInt32>, _ h4: SIMD2<UInt32>,
        _ h5: SIMD2<UInt32>, _ h6: SIMD2<UInt32>, _ h7: SIMD2<UInt32>, _ h8: SIMD2<UInt32>, _ h9: SIMD2<UInt32>
    ) {
        self.h0 = h0; self.h1 = h1; self.h2 = h2; self.h3 = h3; self.h4 = h4
        self.h5 = h5; self.h6 = h6; self.h7 = h7; self.h8 = h8; self.h9 = h9
    }

    @inline(always)
    static func fromBytes(_ s: borrowing Span<UInt8>) -> Field25519x2 {
        let raw = s.bytes
        let w0 = UInt64(littleEndian: raw.load(fromByteOffset: 0, as: UInt64.self))
        let w1 = UInt64(littleEndian: raw.load(fromByteOffset: 8, as: UInt64.self))
        let w2 = UInt64(littleEndian: raw.load(fromByteOffset: 16, as: UInt64.self))
        let w3 = UInt64(littleEndian: raw.load(fromByteOffset: 24, as: UInt64.self)) & 0x7FFF_FFFF_FFFF_FFFF
        let m26: UInt64 = 0x03FF_FFFF
        let m25: UInt64 = 0x01FF_FFFF
        return Field25519x2(
            SIMD2<UInt32>(repeating: UInt32(w0 & m26)),
            SIMD2<UInt32>(repeating: UInt32((w0 &>> 26) & m25)),
            SIMD2<UInt32>(repeating: UInt32(((w0 &>> 51) | (w1 &<< 13)) & m26)),
            SIMD2<UInt32>(repeating: UInt32((w1 &>> 13) & m25)),
            SIMD2<UInt32>(repeating: UInt32((w1 &>> 38) & m26)),
            SIMD2<UInt32>(repeating: UInt32(w2 & m25)),
            SIMD2<UInt32>(repeating: UInt32((w2 &>> 25) & m26)),
            SIMD2<UInt32>(repeating: UInt32(((w2 &>> 51) | (w3 &<< 13)) & m25)),
            SIMD2<UInt32>(repeating: UInt32((w3 &>> 12) & m26)),
            SIMD2<UInt32>(repeating: UInt32((w3 &>> 38) & m25))
        )
    }

    @inline(always)
    static func pack(oneInLane0And x1: Field25519x2) -> Field25519x2 {
        Field25519x2(
            SIMD2<UInt32>(1, x1.h0[1]),
            SIMD2<UInt32>(0, x1.h1[1]),
            SIMD2<UInt32>(0, x1.h2[1]),
            SIMD2<UInt32>(0, x1.h3[1]),
            SIMD2<UInt32>(0, x1.h4[1]),
            SIMD2<UInt32>(0, x1.h5[1]),
            SIMD2<UInt32>(0, x1.h6[1]),
            SIMD2<UInt32>(0, x1.h7[1]),
            SIMD2<UInt32>(0, x1.h8[1]),
            SIMD2<UInt32>(0, x1.h9[1])
        )
    }

    @inline(always)
    static func packZeroOne() -> Field25519x2 {
        let z = SIMD2<UInt32>(0, 0)
        return Field25519x2(SIMD2<UInt32>(0, 1), z, z, z, z, z, z, z, z, z)
    }

    @inline(always)
    mutating func cswapLanes(_ bit: UInt32) {
        let mask = SIMD2<UInt32>(repeating: 0 &- (bit & 1))
        @inline(always)
        func swap2(_ v: inout SIMD2<UInt32>) {
            let rev = SIMD2<UInt32>(v[1], v[0])
            v = (rev & mask) | (v & ~mask)
        }
        swap2(&h0); swap2(&h1); swap2(&h2); swap2(&h3); swap2(&h4)
        swap2(&h5); swap2(&h6); swap2(&h7); swap2(&h8); swap2(&h9)
    }

    @inline(always)
    static func + (a: Field25519x2, b: Field25519x2) -> Field25519x2 {
        Field25519x2(
            a.h0 &+ b.h0, a.h1 &+ b.h1, a.h2 &+ b.h2, a.h3 &+ b.h3, a.h4 &+ b.h4,
            a.h5 &+ b.h5, a.h6 &+ b.h6, a.h7 &+ b.h7, a.h8 &+ b.h8, a.h9 &+ b.h9
        )
    }

    @inline(always)
    static func - (a: Field25519x2, b: Field25519x2) -> Field25519x2 {
        Field25519x2(
            (a.h0 &+ twoP0) &- b.h0,
            (a.h1 &+ twoPOdd) &- b.h1,
            (a.h2 &+ twoPEven) &- b.h2,
            (a.h3 &+ twoPOdd) &- b.h3,
            (a.h4 &+ twoPEven) &- b.h4,
            (a.h5 &+ twoPOdd) &- b.h5,
            (a.h6 &+ twoPEven) &- b.h6,
            (a.h7 &+ twoPOdd) &- b.h7,
            (a.h8 &+ twoPEven) &- b.h8,
            (a.h9 &+ twoPOdd) &- b.h9
        )
    }

    @inline(always)
    static func zipLo(_ a: Field25519x2, _ b: Field25519x2) -> Field25519x2 {
        Field25519x2(
            SIMD2(a.h0[0], b.h0[0]), SIMD2(a.h1[0], b.h1[0]), SIMD2(a.h2[0], b.h2[0]), SIMD2(a.h3[0], b.h3[0]), SIMD2(a.h4[0], b.h4[0]),
            SIMD2(a.h5[0], b.h5[0]), SIMD2(a.h6[0], b.h6[0]), SIMD2(a.h7[0], b.h7[0]), SIMD2(a.h8[0], b.h8[0]), SIMD2(a.h9[0], b.h9[0])
        )
    }

    @inline(always)
    static func zipHi(_ a: Field25519x2, _ b: Field25519x2) -> Field25519x2 {
        Field25519x2(
            SIMD2(a.h0[1], b.h0[1]), SIMD2(a.h1[1], b.h1[1]), SIMD2(a.h2[1], b.h2[1]), SIMD2(a.h3[1], b.h3[1]), SIMD2(a.h4[1], b.h4[1]),
            SIMD2(a.h5[1], b.h5[1]), SIMD2(a.h6[1], b.h6[1]), SIMD2(a.h7[1], b.h7[1]), SIMD2(a.h8[1], b.h8[1]), SIMD2(a.h9[1], b.h9[1])
        )
    }

    @inline(always)
    static func zipLoHi(_ a: Field25519x2, _ b: Field25519x2) -> Field25519x2 {
        Field25519x2(
            SIMD2(a.h0[0], b.h0[1]), SIMD2(a.h1[0], b.h1[1]), SIMD2(a.h2[0], b.h2[1]), SIMD2(a.h3[0], b.h3[1]), SIMD2(a.h4[0], b.h4[1]),
            SIMD2(a.h5[0], b.h5[1]), SIMD2(a.h6[0], b.h6[1]), SIMD2(a.h7[0], b.h7[1]), SIMD2(a.h8[0], b.h8[1]), SIMD2(a.h9[0], b.h9[1])
        )
    }

    @inline(always)
    static func zipHiLo(_ a: Field25519x2, _ b: Field25519x2) -> Field25519x2 {
        Field25519x2(
            SIMD2(a.h0[1], b.h0[0]), SIMD2(a.h1[1], b.h1[0]), SIMD2(a.h2[1], b.h2[0]), SIMD2(a.h3[1], b.h3[0]), SIMD2(a.h4[1], b.h4[0]),
            SIMD2(a.h5[1], b.h5[0]), SIMD2(a.h6[1], b.h6[0]), SIMD2(a.h7[1], b.h7[0]), SIMD2(a.h8[1], b.h8[0]), SIMD2(a.h9[1], b.h9[0])
        )
    }

    @inline(always)
    func splatLo() -> Field25519x2 {
        Field25519x2(
            SIMD2(repeating: h0[0]), SIMD2(repeating: h1[0]), SIMD2(repeating: h2[0]), SIMD2(repeating: h3[0]), SIMD2(repeating: h4[0]),
            SIMD2(repeating: h5[0]), SIMD2(repeating: h6[0]), SIMD2(repeating: h7[0]), SIMD2(repeating: h8[0]), SIMD2(repeating: h9[0])
        )
    }

    @inline(always)
    func splatHi() -> Field25519x2 {
        Field25519x2(
            SIMD2(repeating: h0[1]), SIMD2(repeating: h1[1]), SIMD2(repeating: h2[1]), SIMD2(repeating: h3[1]), SIMD2(repeating: h4[1]),
            SIMD2(repeating: h5[1]), SIMD2(repeating: h6[1]), SIMD2(repeating: h7[1]), SIMD2(repeating: h8[1]), SIMD2(repeating: h9[1])
        )
    }

    /// Widening NEON multiply (`umull.2d`).
    @inline(always)
    private static func wmul(_ a: SIMD2<UInt32>, _ b: SIMD2<UInt32>) -> SIMD2<UInt64> {
        SIMD2<UInt64>(truncatingIfNeeded: a) &* SIMD2<UInt64>(truncatingIfNeeded: b)
    }

    /// Parallel two-lane carry propagation across 10 limbs (even 26-bit, odd 25-bit, `2^255 == 19`).
    @inline(always)
    private static func carry10(
        _ t0: SIMD2<UInt64>, _ t1: SIMD2<UInt64>, _ t2: SIMD2<UInt64>, _ t3: SIMD2<UInt64>, _ t4: SIMD2<UInt64>,
        _ t5: SIMD2<UInt64>, _ t6: SIMD2<UInt64>, _ t7: SIMD2<UInt64>, _ t8: SIMD2<UInt64>, _ t9: SIMD2<UInt64>
    ) -> Field25519x2 {
        var r0 = t0 & mask26
        let u1 = t1 &+ (t0 &>> 26); var r1 = u1 & mask25
        let u2 = t2 &+ (u1 &>> 25); let r2 = u2 & mask26
        let u3 = t3 &+ (u2 &>> 26); let r3 = u3 & mask25
        let u4 = t4 &+ (u3 &>> 25); let r4 = u4 & mask26
        let u5 = t5 &+ (u4 &>> 26); let r5 = u5 & mask25
        let u6 = t6 &+ (u5 &>> 25); let r6 = u6 & mask26
        let u7 = t7 &+ (u6 &>> 26); let r7 = u7 & mask25
        let u8 = t8 &+ (u7 &>> 25); let r8 = u8 & mask26
        let u9 = t9 &+ (u8 &>> 26); let r9 = u9 & mask25
        let c9 = u9 &>> 25
        let u0 = r0 &+ c9 &* 19
        r0 = u0 & mask26
        r1 &+= u0 &>> 26
        return Field25519x2(
            SIMD2<UInt32>(truncatingIfNeeded: r0), SIMD2<UInt32>(truncatingIfNeeded: r1),
            SIMD2<UInt32>(truncatingIfNeeded: r2), SIMD2<UInt32>(truncatingIfNeeded: r3),
            SIMD2<UInt32>(truncatingIfNeeded: r4), SIMD2<UInt32>(truncatingIfNeeded: r5),
            SIMD2<UInt32>(truncatingIfNeeded: r6), SIMD2<UInt32>(truncatingIfNeeded: r7),
            SIMD2<UInt32>(truncatingIfNeeded: r8), SIMD2<UInt32>(truncatingIfNeeded: r9)
        )
    }

    /// Computes `bb + 121666 * e` in a single carry pass (10 widening NEON MACs).
    @inline(always)
    static func bbPlusMul121666(bb: Field25519x2, e: Field25519x2) -> Field25519x2 {
        let k = SIMD2<UInt32>(repeating: 121666)
        return carry10(
            SIMD2<UInt64>(truncatingIfNeeded: bb.h0) &+ wmul(e.h0, k),
            SIMD2<UInt64>(truncatingIfNeeded: bb.h1) &+ wmul(e.h1, k),
            SIMD2<UInt64>(truncatingIfNeeded: bb.h2) &+ wmul(e.h2, k),
            SIMD2<UInt64>(truncatingIfNeeded: bb.h3) &+ wmul(e.h3, k),
            SIMD2<UInt64>(truncatingIfNeeded: bb.h4) &+ wmul(e.h4, k),
            SIMD2<UInt64>(truncatingIfNeeded: bb.h5) &+ wmul(e.h5, k),
            SIMD2<UInt64>(truncatingIfNeeded: bb.h6) &+ wmul(e.h6, k),
            SIMD2<UInt64>(truncatingIfNeeded: bb.h7) &+ wmul(e.h7, k),
            SIMD2<UInt64>(truncatingIfNeeded: bb.h8) &+ wmul(e.h8, k),
            SIMD2<UInt64>(truncatingIfNeeded: bb.h9) &+ wmul(e.h9, k)
        )
    }

    /// 55-`umlal.2d` paired squaring of two `GF(2^255 - 19)` elements simultaneously.
    @inline(always)
    func squared() -> Field25519x2 {
        @inline(always) func wmul(_ a: SIMD2<UInt32>, _ b: SIMD2<UInt32>) -> SIMD2<UInt64> { Self.wmul(a, b) }
        let a0_2 = h0 &<< 1, a1_2 = h1 &<< 1, a2_2 = h2 &<< 1, a3_2 = h3 &<< 1, a4_2 = h4 &<< 1
        let a5_2 = h5 &<< 1, a6_2 = h6 &<< 1, a7_2 = h7 &<< 1, a8_2 = h8 &<< 1, a9_2 = h9 &<< 1
        let a1_4 = h1 &<< 2, a3_4 = h3 &<< 2, a5_4 = h5 &<< 2, a7_4 = h7 &<< 2
        let k19 = SIMD2<UInt32>(repeating: 19)
        let a5_19 = h5 &* k19, a6_19 = h6 &* k19, a7_19 = h7 &* k19, a8_19 = h8 &* k19, a9_19 = h9 &* k19

        let t0 = wmul(h0, h0) &+ wmul(a1_4, a9_19) &+ wmul(a2_2, a8_19) &+ wmul(a3_4, a7_19) &+ wmul(a4_2, a6_19) &+ wmul(a5_2, a5_19)
        let t1 = wmul(a0_2, h1) &+ wmul(a2_2, a9_19) &+ wmul(a3_2, a8_19) &+ wmul(a4_2, a7_19) &+ wmul(a5_2, a6_19)
        let t2 = wmul(a0_2, h2) &+ wmul(a1_2, h1) &+ wmul(a3_4, a9_19) &+ wmul(a4_2, a8_19) &+ wmul(a5_4, a7_19) &+ wmul(h6, a6_19)
        let t3 = wmul(a0_2, h3) &+ wmul(a1_2, h2) &+ wmul(a4_2, a9_19) &+ wmul(a5_2, a8_19) &+ wmul(a6_2, a7_19)
        let t4 = wmul(a0_2, h4) &+ wmul(a1_4, h3) &+ wmul(h2, h2) &+ wmul(a5_4, a9_19) &+ wmul(a6_2, a8_19) &+ wmul(a7_2, a7_19)
        let t5 = wmul(a0_2, h5) &+ wmul(a1_2, h4) &+ wmul(a2_2, h3) &+ wmul(a6_2, a9_19) &+ wmul(a7_2, a8_19)
        let t6 = wmul(a0_2, h6) &+ wmul(a1_4, h5) &+ wmul(a2_2, h4) &+ wmul(a3_2, h3) &+ wmul(a7_4, a9_19) &+ wmul(h8, a8_19)
        let t7 = wmul(a0_2, h7) &+ wmul(a1_2, h6) &+ wmul(a2_2, h5) &+ wmul(a3_2, h4) &+ wmul(a8_2, a9_19)
        let t8 = wmul(a0_2, h8) &+ wmul(a1_4, h7) &+ wmul(a2_2, h6) &+ wmul(a3_4, h5) &+ wmul(h4, h4) &+ wmul(a9_2, a9_19)
        let t9 = wmul(a0_2, h9) &+ wmul(a1_2, h8) &+ wmul(a2_2, h7) &+ wmul(a3_2, h6) &+ wmul(a4_2, h5)

        return Field25519x2.carry10(t0, t1, t2, t3, t4, t5, t6, t7, t8, t9)
    }

    /// 100-`umlal.2d` paired multiplication of two `GF(2^255 - 19)` pairs simultaneously.
    @inline(always)
    static func * (a: Field25519x2, b: Field25519x2) -> Field25519x2 {
        let a1_2 = a.h1 &<< 1, a3_2 = a.h3 &<< 1, a5_2 = a.h5 &<< 1, a7_2 = a.h7 &<< 1, a9_2 = a.h9 &<< 1
        let k19 = SIMD2<UInt32>(repeating: 19)
        let b1_19 = b.h1 &* k19, b2_19 = b.h2 &* k19, b3_19 = b.h3 &* k19
        let b4_19 = b.h4 &* k19, b5_19 = b.h5 &* k19, b6_19 = b.h6 &* k19
        let b7_19 = b.h7 &* k19, b8_19 = b.h8 &* k19, b9_19 = b.h9 &* k19

        let t0 = wmul(a.h0, b.h0) &+ wmul(a1_2, b9_19) &+ wmul(a.h2, b8_19) &+ wmul(a3_2, b7_19) &+ wmul(a.h4, b6_19)
            &+ wmul(a5_2, b5_19) &+ wmul(a.h6, b4_19) &+ wmul(a7_2, b3_19) &+ wmul(a.h8, b2_19) &+ wmul(a9_2, b1_19)
        let t1 = wmul(a.h0, b.h1) &+ wmul(a.h1, b.h0) &+ wmul(a.h2, b9_19) &+ wmul(a.h3, b8_19) &+ wmul(a.h4, b7_19)
            &+ wmul(a.h5, b6_19) &+ wmul(a.h6, b5_19) &+ wmul(a.h7, b4_19) &+ wmul(a.h8, b3_19) &+ wmul(a.h9, b2_19)
        let t2 = wmul(a.h0, b.h2) &+ wmul(a1_2, b.h1) &+ wmul(a.h2, b.h0) &+ wmul(a3_2, b9_19) &+ wmul(a.h4, b8_19)
            &+ wmul(a5_2, b7_19) &+ wmul(a.h6, b6_19) &+ wmul(a7_2, b5_19) &+ wmul(a.h8, b4_19) &+ wmul(a9_2, b3_19)
        let t3 = wmul(a.h0, b.h3) &+ wmul(a.h1, b.h2) &+ wmul(a.h2, b.h1) &+ wmul(a.h3, b.h0) &+ wmul(a.h4, b9_19)
            &+ wmul(a.h5, b8_19) &+ wmul(a.h6, b7_19) &+ wmul(a.h7, b6_19) &+ wmul(a.h8, b5_19) &+ wmul(a.h9, b4_19)
        let t4 = wmul(a.h0, b.h4) &+ wmul(a1_2, b.h3) &+ wmul(a.h2, b.h2) &+ wmul(a3_2, b.h1) &+ wmul(a.h4, b.h0)
            &+ wmul(a5_2, b9_19) &+ wmul(a.h6, b8_19) &+ wmul(a7_2, b7_19) &+ wmul(a.h8, b6_19) &+ wmul(a9_2, b5_19)
        let t5 = wmul(a.h0, b.h5) &+ wmul(a.h1, b.h4) &+ wmul(a.h2, b.h3) &+ wmul(a.h3, b.h2) &+ wmul(a.h4, b.h1)
            &+ wmul(a.h5, b.h0) &+ wmul(a.h6, b9_19) &+ wmul(a.h7, b8_19) &+ wmul(a.h8, b7_19) &+ wmul(a.h9, b6_19)
        let t6 = wmul(a.h0, b.h6) &+ wmul(a1_2, b.h5) &+ wmul(a.h2, b.h4) &+ wmul(a3_2, b.h3) &+ wmul(a.h4, b.h2)
            &+ wmul(a5_2, b.h1) &+ wmul(a.h6, b.h0) &+ wmul(a7_2, b9_19) &+ wmul(a.h8, b8_19) &+ wmul(a9_2, b7_19)
        let t7 = wmul(a.h0, b.h7) &+ wmul(a.h1, b.h6) &+ wmul(a.h2, b.h5) &+ wmul(a.h3, b.h4) &+ wmul(a.h4, b.h3)
            &+ wmul(a.h5, b.h2) &+ wmul(a.h6, b.h1) &+ wmul(a.h7, b.h0) &+ wmul(a.h8, b9_19) &+ wmul(a.h9, b8_19)
        let t8 = wmul(a.h0, b.h8) &+ wmul(a1_2, b.h7) &+ wmul(a.h2, b.h6) &+ wmul(a3_2, b.h5) &+ wmul(a.h4, b.h4)
            &+ wmul(a5_2, b.h3) &+ wmul(a.h6, b.h2) &+ wmul(a7_2, b.h1) &+ wmul(a.h8, b.h0) &+ wmul(a9_2, b9_19)
        let t9 = wmul(a.h0, b.h9) &+ wmul(a.h1, b.h8) &+ wmul(a.h2, b.h7) &+ wmul(a.h3, b.h6) &+ wmul(a.h4, b.h5)
            &+ wmul(a.h5, b.h4) &+ wmul(a.h6, b.h3) &+ wmul(a.h7, b.h2) &+ wmul(a.h8, b.h1) &+ wmul(a.h9, b.h0)

        return carry10(t0, t1, t2, t3, t4, t5, t6, t7, t8, t9)
    }

    /// Converts lane 0 from 10-limb radix-2^25.5 to 4-limb `Field25519` for final inversion.
    @inline(always)
    func lane0ToField25519() -> Field25519 {
        let m26: UInt64 = 0x03FF_FFFF
        let m25: UInt64 = 0x01FF_FFFF
        var c0 = UInt64(h0[0]), c1 = UInt64(h1[0]), c2 = UInt64(h2[0]), c3 = UInt64(h3[0]), c4 = UInt64(h4[0])
        var c5 = UInt64(h5[0]), c6 = UInt64(h6[0]), c7 = UInt64(h7[0]), c8 = UInt64(h8[0]), c9 = UInt64(h9[0])
        for _ in 0..<2 {
            c1 &+= c0 &>> 26; c0 &= m26
            c2 &+= c1 &>> 25; c1 &= m25
            c3 &+= c2 &>> 26; c2 &= m26
            c4 &+= c3 &>> 25; c3 &= m25
            c5 &+= c4 &>> 26; c4 &= m26
            c6 &+= c5 &>> 25; c5 &= m25
            c7 &+= c6 &>> 26; c6 &= m26
            c8 &+= c7 &>> 25; c7 &= m25
            c9 &+= c8 &>> 26; c8 &= m26
            c0 &+= (c9 &>> 25) &* 19; c9 &= m25
        }
        return Field25519(
            c0 | (c1 &<< 26) | (c2 &<< 51),
            (c2 &>> 13) | (c3 &<< 13) | (c4 &<< 38),
            c5 | (c6 &<< 25) | (c7 &<< 51),
            (c7 &>> 13) | (c8 &<< 12) | (c9 &<< 38)
        )
    }
}

// MARK: - Ed25519 Signature Verification (RFC 8032)

/// RFC 8032 Ed25519 signature verification reusing ``Field25519`` and ``SHA512``.
public enum Ed25519 {
    /// Group order `L = 2^252 + 27742317777372353535851937790883648493` in little-endian 64-bit limbs.
    private static let orderL: InlineArray<4, UInt64> = [
        0x5812631A5CF5D3ED,
        0x14DEF9DEA2F79CD6,
        0x0000000000000000,
        0x1000000000000000,
    ]

    /// Base point `B` in extended twisted Edwards coordinates `(X:Y:Z:T)`.
    private struct ExtPoint {
        var x: Field25519
        var y: Field25519
        var z: Field25519
        var t: Field25519

        static let identity = ExtPoint(x: .zero, y: .one, z: .one, t: .zero)

        static let basePoint: ExtPoint = {
            // Basepoint B: y = 4/5 mod p, x positive (even), RFC 8032 §5.1
            let x = Field25519(
                0xC9562D608F25D51A,
                0x692CC7609525A7B2,
                0xC0A4E231FDD6DC5C,
                0x216936D3CD6E53FE
            )
            let y = Field25519(
                0x6666666666666658,
                0x6666666666666666,
                0x6666666666666666,
                0x6666666666666666
            )
            return ExtPoint(x: x, y: y, z: .one, t: x * y)
        }()

        static func decode(_ bytes: borrowing Span<UInt8>) -> ExtPoint? {
            guard bytes.count == 32 else { return nil }
            let signBit = (bytes[31] &>> 7) & 1
            var yArr = InlineArray<32, UInt8>(repeating: 0)
            for i in 0..<32 { yArr[i] = bytes[i] }
            yArr[31] &= 0x7F
            let y = Field25519.fromBytes(yArr.span)
            // Enforce canonical encoding y < p
            let canonical = y.toBytes()
            guard constantTimeEqual(canonical.span, yArr.span) else { return nil }

            let y2 = y.sq()
            let u = y2 - .one
            let v = Field25519.edwardsD * y2 + .one
            let v3 = v.sq() * v
            let v7 = v3.sq() * v
            var x = (u * v3) * (u * v7).pow22523()

            let check = v * x.sq()
            if !check.equals(u) {
                if check.equals(.one - y2) {
                    x = x * Field25519.sqrtM1
                } else {
                    return nil
                }
            }
            let xBytes = x.toBytes()
            let xIsZero = x.equals(.zero)
            if xIsZero && signBit == 1 { return nil }
            if (xBytes[0] & 1) != signBit {
                x = Self.negateReduced(x)
            }
            return ExtPoint(x: x, y: y, z: .one, t: x * y)
        }

        func doubled() -> ExtPoint {
            let a = x.sq()
            let b = y.sq()
            let c = z.sq()
            let c2 = c + c
            let d = Field25519.zero - a
            let e = (x + y).sq() - a - b
            let g = d + b
            let f = g - c2
            let h = d - b
            return ExtPoint(x: e * f, y: g * h, z: f * g, t: e * h)
        }

        func added(to q: ExtPoint) -> ExtPoint {
            let a = (y - x) * (q.y - q.x)
            let b = (y + x) * (q.y + q.x)
            let k = Field25519.edwardsD + Field25519.edwardsD
            let c = (t * k) * q.t
            let d = (z + z) * q.z
            let e = b - a
            let f = d - c
            let g = d + c
            let h = b + a
            return ExtPoint(x: e * f, y: g * h, z: f * g, t: e * h)
        }

        func scalarMul(_ scalarLE: borrowing Span<UInt8>) -> ExtPoint {
            var acc = ExtPoint.identity
            var base = self
            for byteIdx in 0..<scalarLE.count {
                let byte = scalarLE[byteIdx]
                for bit in 0..<8 {
                    if ((byte &>> bit) & 1) != 0 {
                        acc = acc.added(to: base)
                    }
                    base = base.doubled()
                }
            }
            return acc
        }

        @inline(always)
        static func cselect(_ bit: UInt64, ifOne a: ExtPoint, ifZero b: ExtPoint) -> ExtPoint {
            var x0 = b.x, x1 = a.x
            var y0 = b.y, y1 = a.y
            var z0 = b.z, z1 = a.z
            var t0 = b.t, t1 = a.t
            Field25519.cswap(bit, &x0, &x1)
            Field25519.cswap(bit, &y0, &y1)
            Field25519.cswap(bit, &z0, &z1)
            Field25519.cswap(bit, &t0, &t1)
            return ExtPoint(x: x0, y: y0, z: z0, t: t0)
        }

        /// Constant-time scalar multiplication (always performs addition + doubling + conditional select).
        func scalarMulConstantTime(_ scalarLE: borrowing Span<UInt8>) -> ExtPoint {
            var acc = ExtPoint.identity
            var base = self
            for byteIdx in 0..<scalarLE.count {
                let byte = scalarLE[byteIdx]
                for bit in 0..<8 {
                    let sum = acc.added(to: base)
                    acc = ExtPoint.cselect(UInt64((byte &>> bit) & 1), ifOne: sum, ifZero: acc)
                    base = base.doubled()
                }
            }
            return acc
        }

        @inline(always)
        private static func negateReduced(_ a: Field25519) -> Field25519 {
            Field25519.zero - a
        }

        @inline(always)
        func negated() -> ExtPoint {
            ExtPoint(x: Self.negateReduced(x), y: y, z: z, t: Self.negateReduced(t))
        }

        /// Computes `[s]B + [k]A` in a single 255-doubling loop using wNAF (`w = 5` for `s`, `w = 4` for `k`).
        /// Used exclusively for public Ed25519 signature verification (RFC 8032 §5.1.7).
        static func doubleScalarMul(s: borrowing Span<UInt8>, b: ExtPoint, k: borrowing Span<UInt8>, a: ExtPoint) -> ExtPoint {
            // Compute signed wNAF digit arrays (non-adjacent form: at most 1 non-zero digit per w+1 bits!)
            @inline(always)
            func computeWNAF(_ scalar: borrowing Span<UInt8>, width w: Int) -> InlineArray<256, Int8> {
                var naf = InlineArray<256, Int8>(repeating: 0)
                // Load 256-bit LE integer into 5 UInt64 limbs for carry propagation
                var w0: UInt64 = 0, w1: UInt64 = 0, w2: UInt64 = 0, w3: UInt64 = 0
                let raw = scalar.bytes
                w0 = UInt64(littleEndian: raw.load(fromByteOffset: 0, as: UInt64.self))
                w1 = UInt64(littleEndian: raw.load(fromByteOffset: 8, as: UInt64.self))
                w2 = UInt64(littleEndian: raw.load(fromByteOffset: 16, as: UInt64.self))
                w3 = UInt64(littleEndian: raw.load(fromByteOffset: 24, as: UInt64.self))
                var w4: UInt64 = 0
                let windowMask: UInt64 = (1 &<< UInt64(w)) &- 1
                let half: Int = 1 &<< (w &- 1)
                let full: Int = 1 &<< w

                var bit = 0
                while bit < 256 && (w0 | w1 | w2 | w3 | w4) != 0 {
                    if (w0 & 1) != 0 {
                        var digit = Int(w0 & windowMask)
                        if digit >= half {
                            digit &-= full
                            // Add (-digit) = |digit| to w0..w4
                            let addVal = UInt64(-digit)
                            let (s0, c0) = w0.addingReportingOverflow(addVal); w0 = s0
                            if c0 {
                                let (s1, c1) = w1.addingReportingOverflow(1); w1 = s1
                                if c1 {
                                    let (s2, c2) = w2.addingReportingOverflow(1); w2 = s2
                                    if c2 {
                                        let (s3, c3) = w3.addingReportingOverflow(1); w3 = s3
                                        if c3 { w4 &+= 1 }
                                    }
                                }
                            }
                        } else {
                            // Subtract digit from w0..w4
                            let subVal = UInt64(digit)
                            let (d0, b0) = w0.subtractingReportingOverflow(subVal); w0 = d0
                            if b0 {
                                let (d1, b1) = w1.subtractingReportingOverflow(1); w1 = d1
                                if b1 {
                                    let (d2, b2) = w2.subtractingReportingOverflow(1); w2 = d2
                                    if b2 {
                                        let (d3, b3) = w3.subtractingReportingOverflow(1); w3 = d3
                                        if b3 { w4 &-= 1 }
                                    }
                                }
                            }
                        }
                        naf[bit] = Int8(digit)
                    }
                    // Shift right by 1
                    w0 = (w0 &>> 1) | (w1 &<< 63)
                    w1 = (w1 &>> 1) | (w2 &<< 63)
                    w2 = (w2 &>> 1) | (w3 &<< 63)
                    w3 = (w3 &>> 1) | (w4 &<< 63)
                    w4 &>>= 1
                    bit &+= 1
                }
                return naf
            }

            // Precompute odd multiples [1, 3, 5, 7, 9, 11, 13, 15] * B and [1, 3, 5, 7] * A
            let b2 = b.doubled()
            var bOdd = InlineArray<8, ExtPoint>(repeating: .identity)
            bOdd[0] = b
            for i in 1..<8 { bOdd[i] = bOdd[i &- 1].added(to: b2) }

            let a2 = a.doubled()
            var aOdd = InlineArray<4, ExtPoint>(repeating: .identity)
            aOdd[0] = a
            for i in 1..<4 { aOdd[i] = aOdd[i &- 1].added(to: a2) }

            let nafS = computeWNAF(s, width: 5)
            let nafK = computeWNAF(k, width: 4)

            var top = 255
            while top > 0 && nafS[top] == 0 && nafK[top] == 0 { top &-= 1 }

            var acc = ExtPoint.identity
            var i = top
            while i >= 0 {
                acc = acc.doubled()
                let ds = Int(nafS[i])
                if ds > 0 {
                    acc = acc.added(to: bOdd[(ds &- 1) &>> 1])
                } else if ds < 0 {
                    acc = acc.added(to: bOdd[((-ds) &- 1) &>> 1].negated())
                }
                let dk = Int(nafK[i])
                if dk > 0 {
                    acc = acc.added(to: aOdd[(dk &- 1) &>> 1])
                } else if dk < 0 {
                    acc = acc.added(to: aOdd[((-dk) &- 1) &>> 1].negated())
                }
                i &-= 1
            }
            return acc
        }

        func encode() -> InlineArray<32, UInt8> {
            let recip = z.invert()
            let ax = (x * recip).toBytes()
            var ay = (y * recip).toBytes()
            ay[31] |= (ax[0] & 1) &<< 7
            return ay
        }
    }

    /// Checks strictly whether a 32-byte little-endian integer `s < L`.
    private static func isCanonicalScalar(_ s: borrowing Span<UInt8>) -> Bool {
        guard s.count == 32 else { return false }
        var w = InlineArray<4, UInt64>(repeating: 0)
        for i in 0..<4 {
            let o = i &* 8
            w[i] = UInt64(s[o]) | (UInt64(s[o &+ 1]) << 8) | (UInt64(s[o &+ 2]) << 16) | (UInt64(s[o &+ 3]) << 24)
                | (UInt64(s[o &+ 4]) << 32) | (UInt64(s[o &+ 5]) << 40) | (UInt64(s[o &+ 6]) << 48) | (UInt64(s[o &+ 7]) << 56)
        }
        for i in stride(from: 3, through: 0, by: -1) {
            if w[i] < orderL[i] { return true }
            if w[i] > orderL[i] { return false }
        }
        return false
    }

    /// Constant-time exact reduction of a 64-byte little-endian integer modulo `L = 2^252 + c`.
    private static func reduceModL(_ digest64: borrowing Span<UInt8>) -> InlineArray<32, UInt8> {
        var r0: UInt64 = 0, r1: UInt64 = 0, r2: UInt64 = 0, r3: UInt64 = 0
        let l0 = orderL[0]
        let l1 = orderL[1]
        let l3 = orderL[3] // 0x1000000000000000
        let mask60: UInt64 = 0x0FFF_FFFF_FFFF_FFFF

        for i in stride(from: 63, through: 0, by: -1) {
            // rem = r * 256 + digest64[i]
            let r4 = r3 &>> 56
            r3 = (r3 &<< 8) | (r2 &>> 56)
            r2 = (r2 &<< 8) | (r1 &>> 56)
            r1 = (r1 &<< 8) | (r0 &>> 56)
            r0 = (r0 &<< 8) | UInt64(digest64[i])

            // q = floor(rem / 2^252) <= 256; rem - q*L = (rem mod 2^252) - q*c
            let q = (r3 &>> 60) | (r4 &<< 4)
            r3 &= mask60

            let t0 = UInt128(q) &* UInt128(l0)
            let p0 = UInt64(truncatingIfNeeded: t0)
            let t1 = UInt128(q) &* UInt128(l1) &+ (t0 &>> 64)
            let p1 = UInt64(truncatingIfNeeded: t1)
            let p2 = UInt64(truncatingIfNeeded: t1 &>> 64)

            let d0w = UInt128(r0) &- UInt128(p0)
            let d1w = UInt128(r1) &- UInt128(p1) &- (d0w &>> 127)
            let d2w = UInt128(r2) &- UInt128(p2) &- (d1w &>> 127)
            let d3w = UInt128(r3) &- (d2w &>> 127)

            // Constant-time branchless conditional add of L if subtraction underflowed
            let mask: UInt64 = 0 &- UInt64(truncatingIfNeeded: d3w &>> 127)
            let s0w = UInt128(UInt64(truncatingIfNeeded: d0w)) &+ UInt128(l0 & mask)
            let s1w = UInt128(UInt64(truncatingIfNeeded: d1w)) &+ UInt128(l1 & mask) &+ (s0w &>> 64)
            let s2w = UInt128(UInt64(truncatingIfNeeded: d2w)) &+ (s1w &>> 64)
            let s3 = UInt64(truncatingIfNeeded: d3w) &+ (l3 & mask) &+ UInt64(truncatingIfNeeded: s2w &>> 64)
            r0 = UInt64(truncatingIfNeeded: s0w)
            r1 = UInt64(truncatingIfNeeded: s1w)
            r2 = UInt64(truncatingIfNeeded: s2w)
            r3 = s3
        }

        var out = InlineArray<32, UInt8>(repeating: 0)
        for j in 0..<8 {
            out[j] = UInt8(truncatingIfNeeded: r0 &>> UInt64(j &* 8))
            out[8 &+ j] = UInt8(truncatingIfNeeded: r1 &>> UInt64(j &* 8))
            out[16 &+ j] = UInt8(truncatingIfNeeded: r2 &>> UInt64(j &* 8))
            out[24 &+ j] = UInt8(truncatingIfNeeded: r3 &>> UInt64(j &* 8))
        }
        return out
    }

    /// Computes `(r + k * a) mod L` in constant time for RFC 8032 §5.1.6 signing.
    private static func scalarMulAddModL(
        r: borrowing Span<UInt8>,
        k: borrowing Span<UInt8>,
        a: borrowing Span<UInt8>
    ) -> InlineArray<32, UInt8> {
        @inline(always)
        func load4(_ s: borrowing Span<UInt8>) -> InlineArray<4, UInt64> {
            var w = InlineArray<4, UInt64>(repeating: 0)
            for i in 0..<4 {
                let o = i &* 8
                w[i] = UInt64(s[o]) | (UInt64(s[o &+ 1]) << 8) | (UInt64(s[o &+ 2]) << 16) | (UInt64(s[o &+ 3]) << 24)
                    | (UInt64(s[o &+ 4]) << 32) | (UInt64(s[o &+ 5]) << 40) | (UInt64(s[o &+ 6]) << 48) | (UInt64(s[o &+ 7]) << 56)
            }
            return w
        }
        let rw = load4(r), kw = load4(k), aw = load4(a)
        var acc = InlineArray<8, UInt64>(repeating: 0)
        for i in 0..<4 { acc[i] = rw[i] }
        for i in 0..<4 {
            var carry: UInt128 = 0
            for j in 0..<4 {
                let prod = UInt128(kw[i]) &* UInt128(aw[j]) &+ UInt128(acc[i &+ j]) &+ carry
                acc[i &+ j] = UInt64(truncatingIfNeeded: prod)
                carry = prod &>> 64
            }
            // Constant-time carry propagation (never branch on secret carry != 0)
            for idx in (i &+ 4)..<8 {
                let s = UInt128(acc[idx]) &+ carry
                acc[idx] = UInt64(truncatingIfNeeded: s)
                carry = s &>> 64
            }
        }
        var bytes = InlineArray<64, UInt8>(repeating: 0)
        for i in 0..<8 {
            for j in 0..<8 {
                bytes[i &* 8 &+ j] = UInt8(truncatingIfNeeded: acc[i] &>> UInt64(j &* 8))
            }
        }
        return reduceModL(bytes.span)
    }

    /// RFC 8032 Ed25519 signing key types (``PrivateKey`` and ``PublicKey``).
    public enum Signing {
        /// A 32-byte Ed25519 verifying public key.
        public struct PublicKey: Equatable, Hashable, Sendable {
            public let rawBytes: InlineArray<32, UInt8>

            public init(rawRepresentation bytes: borrowing Span<UInt8>) throws(CryptoError) {
                guard bytes.count == 32 else { throw .invalidKeyLength }
                var arr = InlineArray<32, UInt8>(repeating: 0)
                for i in 0..<32 { arr[i] = bytes[i] }
                self.rawBytes = arr
            }

            public init(_ rawBytes: InlineArray<32, UInt8>) {
                self.rawBytes = rawBytes
            }

            public var span: Span<UInt8> {
                @_lifetime(borrow self)
                get { rawBytes.span }
            }

            public func isValidSignature(_ signature: borrowing Span<UInt8>, for message: borrowing Span<UInt8>) -> Bool {
                Ed25519.verify(signature: signature, message: message, publicKey: rawBytes.span)
            }

            public static func == (lhs: Self, rhs: Self) -> Bool {
                constantTimeEqual(lhs.rawBytes.span, rhs.rawBytes.span)
            }

            public func hash(into hasher: inout Hasher) {
                for i in 0..<32 { hasher.combine(rawBytes[i]) }
            }
        }

        /// Single-owner Ed25519 signing private key (`~Copyable`, wiped via `memset_s` on `deinit`).
        public struct PrivateKey: ~Copyable, Sendable {
            private var seed: SymmetricKey
            private var scalar: SymmetricKey
            private var prefix: SymmetricKey
            public let publicKey: PublicKey

            private struct ExpandedKey: ~Copyable {
                let scalar: SymmetricKey
                let prefix: SymmetricKey
                let publicKey: PublicKey
            }

            /// Generates a fresh random 32-byte Ed25519 private key from the kernel CSPRNG.
            public init() {
                let s = SymmetricKey(randomByteCount: 32)
                let exp = Self.expand(seed: s)
                self.seed = consume s
                self.scalar = exp.scalar
                self.prefix = exp.prefix
                self.publicKey = exp.publicKey
            }

            /// Creates an Ed25519 signing private key from a 32-byte RFC 8032 seed.
            public init(rawRepresentation bytes: borrowing Span<UInt8>) throws(CryptoError) {
                guard bytes.count == 32 else { throw .invalidKeyLength }
                let s = SymmetricKey(data: bytes)
                let exp = Self.expand(seed: s)
                self.seed = consume s
                self.scalar = exp.scalar
                self.prefix = exp.prefix
                self.publicKey = exp.publicKey
            }

            private static func expand(seed: borrowing SymmetricKey) -> ExpandedKey {
                let dit = TimingSafeScope()
                defer { _ = dit }
                let digest = SHA512.hash(data: seed.span)
                var a = InlineArray<32, UInt8>(repeating: 0)
                for i in 0..<32 { a[i] = digest.span[i] }
                a[0] &= 248
                a[31] &= 127
                a[31] |= 64
                let sc = SymmetricKey(data: a.span)
                let pf = SymmetricKey(data: digest.span.extracting(32..<64))
                let pubBytes = ExtPoint.basePoint.scalarMulConstantTime(a.span).encode()
                var ams = a.mutableSpan
                secureZero(&ams)
                return ExpandedKey(scalar: sc, prefix: pf, publicKey: PublicKey(pubBytes))
            }

            /// Produces a deterministic 64-byte RFC 8032 Ed25519 signature over `message` inside hardware DIT.
            public borrowing func signature(for message: borrowing Span<UInt8>) -> InlineArray<64, UInt8> {
                let dit = TimingSafeScope()
                defer { _ = dit }

                var h1 = SHA512()
                h1.update(data: prefix.span)
                h1.update(data: message)
                let rDigest = h1.finalize()
                var r = reduceModL(rDigest.span)
                let rEncoded = ExtPoint.basePoint.scalarMulConstantTime(r.span).encode()

                var h2 = SHA512()
                h2.update(data: rEncoded.span)
                h2.update(data: publicKey.span)
                h2.update(data: message)
                let kDigest = h2.finalize()
                let k = reduceModL(kDigest.span)
                let s = scalarMulAddModL(r: r.span, k: k.span, a: scalar.span)

                var rms = r.mutableSpan
                secureZero(&rms)

                var sig = InlineArray<64, UInt8>(repeating: 0)
                for i in 0..<32 {
                    sig[i] = rEncoded[i]
                    sig[32 &+ i] = s[i]
                }
                return sig
            }

            public mutating func zeroize() {
                seed.zeroize()
                scalar.zeroize()
                prefix.zeroize()
            }
        }
    }

    /// Verifies a 64-byte RFC 8032 Ed25519 signature over `message` against a 32-byte `publicKey`.
    public static func verify(
        signature: borrowing Span<UInt8>,
        message: borrowing Span<UInt8>,
        publicKey: borrowing Span<UInt8>
    ) -> Bool {
        guard signature.count == 64, publicKey.count == 32 else { return false }
        let rBytes = signature.extracting(0..<32)
        let sBytes = signature.extracting(32..<64)
        guard isCanonicalScalar(sBytes),
              let pointA = ExtPoint.decode(publicKey),
              let pointR = ExtPoint.decode(rBytes)
        else { return false }

        var h = SHA512()
        h.update(data: rBytes)
        h.update(data: publicKey)
        h.update(data: message)
        let digest = h.finalize()
        let k = reduceModL(digest.span)

        // Zero-inversion RFC 8032 §5.1.7 cofactor verification: [8]([S]B - [k]A - R) == O
        // Uses single-loop wNAF Straus/Shamir double-scalar multiplication (zero field inversions!).
        let diff = ExtPoint.doubleScalarMul(s: sBytes, b: .basePoint, k: k.span, a: pointA.negated())
            .added(to: pointR.negated())
        let diff8 = diff.doubled().doubled().doubled()
        return !diff8.z.equals(.zero) && diff8.x.equals(.zero) && diff8.y.equals(diff8.z)
    }
}
