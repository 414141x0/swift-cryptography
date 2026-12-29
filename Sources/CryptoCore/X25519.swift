// X25519.swift — Constant-time RFC 7748 X25519 Key Agreement & RFC 8032 Ed25519 Verification
// over formally-grounded radix-2^51 GF(2^255 - 19) field arithmetic with Apple Silicon DIT.

// MARK: - GF(2^255 - 19) Radix-2^51 Field Arithmetic (5 limbs in InlineArray<5, UInt64>)

/// Constant-time element of `GF(2^255 - 19)` represented as five 51-bit limbs.
struct Field25519: Sendable {
    var l: InlineArray<5, UInt64>

    static let zero = Field25519(0, 0, 0, 0, 0)
    static let one = Field25519(1, 0, 0, 0, 0)
    static let mask51: UInt64 = (1 << 51) - 1

    /// Curve constant `d = -121665 / 121666 mod p` for Ed25519.
    static let edwardsD = Field25519(
        0x00034DCA135978A3,
        0x0001A8283B156EBD,
        0x0005E7A26001C029,
        0x000739C663A03CBB,
        0x00052036CEE2B6FF
    )

    /// `sqrt(-1) = 2^((p-1)/4) mod p` for Ed25519 point decompression.
    static let sqrtM1 = Field25519(
        0x00061B274A0EA0B0,
        0x0000D5A5FC8F189D,
        0x0007EF5E9CBD0C60,
        0x00078595A6804C9E,
        0x0002B8324804FC1D
    )

    @inline(always)
    init(_ l0: UInt64, _ l1: UInt64, _ l2: UInt64, _ l3: UInt64, _ l4: UInt64) {
        self.l = [l0, l1, l2, l3, l4]
    }

    @inline(always)
    static func fromBytes(_ s: borrowing Span<UInt8>) -> Field25519 {
        @inline(always)
        func load8(_ off: Int) -> UInt64 {
            UInt64(s[off]) | (UInt64(s[off &+ 1]) << 8) | (UInt64(s[off &+ 2]) << 16) | (UInt64(s[off &+ 3]) << 24)
                | (UInt64(s[off &+ 4]) << 32) | (UInt64(s[off &+ 5]) << 40) | (UInt64(s[off &+ 6]) << 48) | (UInt64(s[off &+ 7]) << 56)
        }
        let l0 = load8(0) & mask51
        let l1 = (load8(6) &>> 3) & mask51
        let l2 = (load8(12) &>> 6) & mask51
        let l3 = (load8(19) &>> 1) & mask51
        let l4 = (load8(24) &>> 12) & mask51
        return Field25519(l0, l1, l2, l3, l4)
    }

    @inline(always)
    func toBytes() -> InlineArray<32, UInt8> {
        // Carry propagate twice
        var t0 = l[0], t1 = l[1], t2 = l[2], t3 = l[3], t4 = l[4]
        var c = t0 &>> 51; t0 &= Self.mask51; t1 &+= c
        c = t1 &>> 51; t1 &= Self.mask51; t2 &+= c
        c = t2 &>> 51; t2 &= Self.mask51; t3 &+= c
        c = t3 &>> 51; t3 &= Self.mask51; t4 &+= c
        c = t4 &>> 51; t4 &= Self.mask51; t0 &+= c &* 19
        c = t0 &>> 51; t0 &= Self.mask51; t1 &+= c

        // Constant-time canonical reduction: subtract p = 2^255 - 19 if >= p
        var q = (t0 &+ 19) &>> 51
        q = (t1 &+ q) &>> 51
        q = (t2 &+ q) &>> 51
        q = (t3 &+ q) &>> 51
        q = (t4 &+ q) &>> 51

        t0 &+= 19 &* q
        c = t0 &>> 51; t0 &= Self.mask51; t1 &+= c
        c = t1 &>> 51; t1 &= Self.mask51; t2 &+= c
        c = t2 &>> 51; t2 &= Self.mask51; t3 &+= c
        c = t3 &>> 51; t3 &= Self.mask51; t4 &+= c
        t4 &= Self.mask51

        let w0 = t0 | (t1 &<< 51)
        let w1 = (t1 &>> 13) | (t2 &<< 38)
        let w2 = (t2 &>> 26) | (t3 &<< 25)
        let w3 = (t3 &>> 39) | (t4 &<< 12)

        var out = InlineArray<32, UInt8>(repeating: 0)
        for i in 0..<8 {
            out[i] = UInt8(truncatingIfNeeded: w0 &>> UInt64(i &* 8))
            out[8 &+ i] = UInt8(truncatingIfNeeded: w1 &>> UInt64(i &* 8))
            out[16 &+ i] = UInt8(truncatingIfNeeded: w2 &>> UInt64(i &* 8))
            out[24 &+ i] = UInt8(truncatingIfNeeded: w3 &>> UInt64(i &* 8))
        }
        return out
    }

    @inline(always)
    static func + (a: Field25519, b: Field25519) -> Field25519 {
        Field25519(a.l[0] &+ b.l[0], a.l[1] &+ b.l[1], a.l[2] &+ b.l[2], a.l[3] &+ b.l[3], a.l[4] &+ b.l[4])
    }

    @inline(always)
    static func - (a: Field25519, b: Field25519) -> Field25519 {
        // Add 2*p to keep all limbs strictly positive before carry reduction
        let p0: UInt64 = 0xFFFFFFFFFFFDA // 2 * (2^51 - 19)
        let p1: UInt64 = 0xFFFFFFFFFFFFE // 2 * (2^51 - 1)
        var t0 = a.l[0] &+ p0 &- b.l[0]
        var t1 = a.l[1] &+ p1 &- b.l[1]
        var t2 = a.l[2] &+ p1 &- b.l[2]
        var t3 = a.l[3] &+ p1 &- b.l[3]
        var t4 = a.l[4] &+ p1 &- b.l[4]
        var c = t0 &>> 51; t0 &= mask51; t1 &+= c
        c = t1 &>> 51; t1 &= mask51; t2 &+= c
        c = t2 &>> 51; t2 &= mask51; t3 &+= c
        c = t3 &>> 51; t3 &= mask51; t4 &+= c
        c = t4 &>> 51; t4 &= mask51; t0 &+= c &* 19
        return Field25519(t0, t1, t2, t3, t4)
    }

    @inline(always)
    static func * (a: Field25519, b: Field25519) -> Field25519 {
        let a0 = UInt128(a.l[0]), a1 = UInt128(a.l[1]), a2 = UInt128(a.l[2]), a3 = UInt128(a.l[3]), a4 = UInt128(a.l[4])
        let b0 = UInt128(b.l[0]), b1 = UInt128(b.l[1]), b2 = UInt128(b.l[2]), b3 = UInt128(b.l[3]), b4 = UInt128(b.l[4])
        let b1_19 = b1 &* 19, b2_19 = b2 &* 19, b3_19 = b3 &* 19, b4_19 = b4 &* 19

        let t0 = a0 &* b0 &+ a1 &* b4_19 &+ a2 &* b3_19 &+ a3 &* b2_19 &+ a4 &* b1_19
        var t1 = a0 &* b1 &+ a1 &* b0 &+ a2 &* b4_19 &+ a3 &* b3_19 &+ a4 &* b2_19
        var t2 = a0 &* b2 &+ a1 &* b1 &+ a2 &* b0 &+ a3 &* b4_19 &+ a4 &* b3_19
        var t3 = a0 &* b3 &+ a1 &* b2 &+ a2 &* b1 &+ a3 &* b0 &+ a4 &* b4_19
        var t4 = a0 &* b4 &+ a1 &* b3 &+ a2 &* b2 &+ a3 &* b1 &+ a4 &* b0

        let m = UInt128(mask51)
        var r0 = UInt64(truncatingIfNeeded: t0 & m); t1 &+= t0 &>> 51
        var r1 = UInt64(truncatingIfNeeded: t1 & m); t2 &+= t1 &>> 51
        let r2 = UInt64(truncatingIfNeeded: t2 & m); t3 &+= t2 &>> 51
        let r3 = UInt64(truncatingIfNeeded: t3 & m); t4 &+= t3 &>> 51
        let r4 = UInt64(truncatingIfNeeded: t4 & m)
        let carry = UInt64(truncatingIfNeeded: t4 &>> 51)
        r0 &+= carry &* 19
        r1 &+= r0 &>> 51
        r0 &= mask51
        return Field25519(r0, r1, r2, r3, r4)
    }

    @inline(always)
    func mul121666() -> Field25519 {
        let k = UInt128(121666)
        let t0 = UInt128(l[0]) &* k
        let t1 = UInt128(l[1]) &* k &+ (t0 &>> 51)
        let t2 = UInt128(l[2]) &* k &+ (t1 &>> 51)
        let t3 = UInt128(l[3]) &* k &+ (t2 &>> 51)
        let t4 = UInt128(l[4]) &* k &+ (t3 &>> 51)
        let m = UInt128(Self.mask51)
        var r0 = UInt64(truncatingIfNeeded: t0 & m)
        var r1 = UInt64(truncatingIfNeeded: t1 & m)
        let r2 = UInt64(truncatingIfNeeded: t2 & m)
        let r3 = UInt64(truncatingIfNeeded: t3 & m)
        let r4 = UInt64(truncatingIfNeeded: t4 & m)
        r0 &+= UInt64(truncatingIfNeeded: t4 &>> 51) &* 19
        r1 &+= r0 &>> 51
        r0 &= Self.mask51
        return Field25519(r0, r1, r2, r3, r4)
    }

    @inline(always)
    func sq(_ n: Int = 1) -> Field25519 {
        var r = self
        for _ in 0..<n { r = r * r }
        return r
    }

    /// Computes `self^(p - 2) = self^(2^255 - 21) mod p` in constant time.
    func invert() -> Field25519 {
        let z2 = sq()
        let z9 = z2.sq(2) * self
        let z11 = z9 * z2
        let z2_5_0 = z11.sq() * z9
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
        let z2 = sq()
        let z9 = z2.sq(2) * self
        let z11 = z9 * z2
        let z2_5_0 = z11.sq() * z9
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
        for i in 0..<5 {
            let x = mask & (a.l[i] ^ b.l[i])
            a.l[i] ^= x
            b.l[i] ^= x
        }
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

        /// Constant-time RFC 7748 Montgomery ladder (`X25519(k, u)`).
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

            let x1 = Field25519.fromBytes(u.span)
            var x2 = Field25519.one
            var z2 = Field25519.zero
            var x3 = x1
            var z3 = Field25519.one
            var swap: UInt64 = 0

            for t in stride(from: 254, through: 0, by: -1) {
                let kt = UInt64((k[t &>> 3] &>> (t & 7)) & 1)
                swap ^= kt
                Field25519.cswap(swap, &x2, &x3)
                Field25519.cswap(swap, &z2, &z3)
                swap = kt

                let a = x2 + z2
                let aa = a.sq()
                let b = x2 - z2
                let bb = b.sq()
                let e = aa - bb
                let c = x3 + z3
                let d = x3 - z3
                let da = d * a
                let cb = c * b
                x3 = (da + cb).sq()
                z3 = x1 * (da - cb).sq()
                x2 = aa * bb
                z2 = e * (bb + e.mul121666())
            }

            Field25519.cswap(swap, &x2, &x3)
            Field25519.cswap(swap, &z2, &z3)

            var kms = k.mutableSpan
            secureZero(&kms)
            return (x2 * z2.invert()).toBytes()
        }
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
            var yBytes = InlineArray<32, UInt8>(repeating: 0)
            yBytes[0] = 0x58; yBytes[1] = 0x66; yBytes[2] = 0x66; yBytes[3] = 0x66
            for i in 4..<32 { yBytes[i] = 0x66 }
            // Basepoint B: y = 4/5 mod p, x positive (even)
            let x = Field25519(
                0x00062D608F25D51A,
                0x000412A4B4F6592A,
                0x00075B7171A4B31D,
                0x0001FF60527118FE,
                0x000216936D3CD6E5
            )
            let y = Field25519(
                0x0006666666666658,
                0x0004CCCCCCCCCCCC,
                0x0001999999999999,
                0x0003333333333333,
                0x0006666666666666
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
                if check.equals(.zero - u) {
                    x = x * Field25519.sqrtM1
                } else {
                    return nil
                }
            }
            let xBytes = x.toBytes()
            let xIsZero = x.equals(.zero)
            if xIsZero && signBit == 1 { return nil }
            if (xBytes[0] & 1) != signBit {
                x = .zero - x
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

            let (d0, b0) = r0.subtractingReportingOverflow(p0)
            let (d1a, b1a) = r1.subtractingReportingOverflow(p1)
            let (d1, b1b) = d1a.subtractingReportingOverflow(b0 ? 1 : 0)
            let b1: UInt64 = (b1a || b1b) ? 1 : 0
            let (d2a, b2a) = r2.subtractingReportingOverflow(p2)
            let (d2, b2b) = d2a.subtractingReportingOverflow(b1)
            let b2: UInt64 = (b2a || b2b) ? 1 : 0
            let (d3, b3) = r3.subtractingReportingOverflow(b2)

            // Constant-time conditional add of L if subtraction underflowed
            let mask: UInt64 = b3 ? UInt64.max : 0
            let (s0, c0) = d0.addingReportingOverflow(l0 & mask)
            let (s1a, c1a) = d1.addingReportingOverflow(l1 & mask)
            let (s1, c1b) = s1a.addingReportingOverflow(c0 ? 1 : 0)
            let c1: UInt64 = (c1a || c1b) ? 1 : 0
            let (s2, c2) = d2.addingReportingOverflow(c1)
            let s3 = d3 &+ (l3 & mask) &+ (c2 ? 1 : 0)
            r0 = s0; r1 = s1; r2 = s2; r3 = s3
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
            var idx = i &+ 4
            while carry != 0 && idx < 8 {
                let s = UInt128(acc[idx]) &+ carry
                acc[idx] = UInt64(truncatingIfNeeded: s)
                carry = s &>> 64
                idx &+= 1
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

        // Verify [S]B == R + [k]A (and check encoded points match via cofactor-safe 8x check)
        let lhs = ExtPoint.basePoint.scalarMul(sBytes)
        let rhs = pointR.added(to: pointA.scalarMul(k.span))
        let lhs8 = lhs.doubled().doubled().doubled()
        let rhs8 = rhs.doubled().doubled().doubled()
        let e1 = lhs8.encode()
        let e2 = rhs8.encode()
        return constantTimeEqual(e1.span, e2.span)
    }
}
