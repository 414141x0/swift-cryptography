// P256Fast.swift — Dedicated constant-time 4-limb UInt64 Montgomery NIST P-256 (secp256r1) engine.
// Exploits p = 2^256 - 2^224 + 2^192 + 2^96 - 1 (-p^-1 mod 2^64 == 1), Jacobian a = -3 doubling (3M+4S),
// constant-time 4-bit windowed scalar multiplication, and zero heap allocation on the hot field path.

/// Constant-time 4-limb little-endian element in NIST P-256 Montgomery domain (`R = 2^256 mod p`).
struct P256Field: Equatable, Sendable {
    var v0: UInt64
    var v1: UInt64
    var v2: UInt64
    var v3: UInt64

    // p = FFFFFFFF00000001 0000000000000000 00000000FFFFFFFF FFFFFFFFFFFFFFFF
    static let p0: UInt64 = 0xFFFFFFFFFFFFFFFF
    static let p1: UInt64 = 0x00000000FFFFFFFF
    static let p2: UInt64 = 0x0000000000000000
    static let p3: UInt64 = 0xFFFFFFFF00000001

    // R mod p = 2^256 - p = 00000000FFFFFFFE FFFFFFFFFFFFFFFF FFFFFFFF00000000 0000000000000001
    static let one = P256Field(0x0000000000000001, 0xFFFFFFFF00000000, 0xFFFFFFFFFFFFFFFF, 0x00000000FFFFFFFE)
    static let zero = P256Field(0, 0, 0, 0)

    // R^2 mod p = 00000004FFFFFFFD FFFFFFFFFFFFFFFE FFFFFFFBFFFFFFFF 0000000000000003
    static let r2 = P256Field(0x0000000000000003, 0xFFFFFFFBFFFFFFFF, 0xFFFFFFFFFFFFFFFE, 0x00000004FFFFFFFD)

    // Curve parameter b in Montgomery form: b * R mod p
    static let bMont = P256Field(0xD89CDF6229C4BDDF, 0xACF005CD78843090, 0xE5A220ABF7212ED6, 0xDC30061D04874834)

    // Generator G = (Gx, Gy) in Montgomery form
    static let gxMont = P256Field(0x79E730D418A9143C, 0x75BA95FC5FEDB601, 0x79FB732B77622510, 0x18905F76A53755C6)
    static let gyMont = P256Field(0xDDF25357CE95560A, 0x8B4AB8E4BA19E45C, 0xD2E88688DD21F325, 0x8571FF1825885D85)

    @inline(always)
    init(_ v0: UInt64, _ v1: UInt64, _ v2: UInt64, _ v3: UInt64) {
        self.v0 = v0; self.v1 = v1; self.v2 = v2; self.v3 = v3
    }

    var isZero: Bool { (v0 | v1 | v2 | v3) == 0 }

    @inline(always)
    static func select(mask: UInt64, _ a: P256Field, _ b: P256Field) -> P256Field {
        P256Field(
            (a.v0 & mask) | (b.v0 & ~mask),
            (a.v1 & mask) | (b.v1 & ~mask),
            (a.v2 & mask) | (b.v2 & ~mask),
            (a.v3 & mask) | (b.v3 & ~mask)
        )
    }

    @inline(always)
    static func fromBigEndian(_ b: borrowing Span<UInt8>) -> P256Field? {
        guard b.count == 32 else { return nil }
        let raw = b.bytes
        let w3 = UInt64(bigEndian: raw.load(fromByteOffset: 0, as: UInt64.self))
        let w2 = UInt64(bigEndian: raw.load(fromByteOffset: 8, as: UInt64.self))
        let w1 = UInt64(bigEndian: raw.load(fromByteOffset: 16, as: UInt64.self))
        let w0 = UInt64(bigEndian: raw.load(fromByteOffset: 24, as: UInt64.self))
        // Reject >= p
        let (_, b0) = w0.subtractingReportingOverflow(p0)
        let (d1a, b1a) = w1.subtractingReportingOverflow(p1)
        let (_, b1b) = d1a.subtractingReportingOverflow(b0 ? 1 : 0)
        let b1 = b1a || b1b
        let (d2a, b2a) = w2.subtractingReportingOverflow(p2)
        let (_, b2b) = d2a.subtractingReportingOverflow(b1 ? 1 : 0)
        let b2 = b2a || b2b
        let (d3a, b3a) = w3.subtractingReportingOverflow(p3)
        let (_, b3b) = d3a.subtractingReportingOverflow(b2 ? 1 : 0)
        guard b3a || b3b else { return nil }
        return mul(P256Field(w0, w1, w2, w3), r2)
    }

    @inline(always)
    func toBigEndian(into out: inout MutableSpan<UInt8>, offset: Int = 0) {
        let u = P256Field.montReduce(v0, v1, v2, v3, 0, 0, 0, 0)
        var dst = out.mutableBytes
        dst.storeBytes(of: u.v3.bigEndian, toByteOffset: offset, as: UInt64.self)
        dst.storeBytes(of: u.v2.bigEndian, toByteOffset: offset &+ 8, as: UInt64.self)
        dst.storeBytes(of: u.v1.bigEndian, toByteOffset: offset &+ 16, as: UInt64.self)
        dst.storeBytes(of: u.v0.bigEndian, toByteOffset: offset &+ 24, as: UInt64.self)
    }

    @inline(always)
    static func add(_ a: P256Field, _ b: P256Field) -> P256Field {
        let (s0, c0) = a.v0.addingReportingOverflow(b.v0)
        let (s1a, c1a) = a.v1.addingReportingOverflow(b.v1)
        let (s1, c1b) = s1a.addingReportingOverflow(c0 ? 1 : 0)
        let c1 = c1a || c1b
        let (s2a, c2a) = a.v2.addingReportingOverflow(b.v2)
        let (s2, c2b) = s2a.addingReportingOverflow(c1 ? 1 : 0)
        let c2 = c2a || c2b
        let (s3a, c3a) = a.v3.addingReportingOverflow(b.v3)
        let (s3, c3b) = s3a.addingReportingOverflow(c2 ? 1 : 0)
        let carry: UInt64 = (c3a || c3b) ? 1 : 0

        let (d0, b0) = s0.subtractingReportingOverflow(p0)
        let (d1a, b1a) = s1.subtractingReportingOverflow(p1)
        let (d1, b1b) = d1a.subtractingReportingOverflow(b0 ? 1 : 0)
        let b1 = b1a || b1b
        let (d2a, b2a) = s2.subtractingReportingOverflow(p2)
        let (d2, b2b) = d2a.subtractingReportingOverflow(b1 ? 1 : 0)
        let b2 = b2a || b2b
        let (d3a, b3a) = s3.subtractingReportingOverflow(p3)
        let (d3, b3b) = d3a.subtractingReportingOverflow(b2 ? 1 : 0)
        let borrow: UInt64 = (b3a || b3b) ? 1 : 0

        let useSub = ctMask64(carry | (borrow ^ 1))
        return select(mask: useSub, P256Field(d0, d1, d2, d3), P256Field(s0, s1, s2, s3))
    }

    @inline(always)
    static func sub(_ a: P256Field, _ b: P256Field) -> P256Field {
        let (d0, b0) = a.v0.subtractingReportingOverflow(b.v0)
        let (d1a, b1a) = a.v1.subtractingReportingOverflow(b.v1)
        let (d1, b1b) = d1a.subtractingReportingOverflow(b0 ? 1 : 0)
        let b1 = b1a || b1b
        let (d2a, b2a) = a.v2.subtractingReportingOverflow(b.v2)
        let (d2, b2b) = d2a.subtractingReportingOverflow(b1 ? 1 : 0)
        let b2 = b2a || b2b
        let (d3a, b3a) = a.v3.subtractingReportingOverflow(b.v3)
        let (d3, b3b) = d3a.subtractingReportingOverflow(b2 ? 1 : 0)
        let mask = ctMask64((b3a || b3b) ? 1 : 0)

        let (r0, c0) = d0.addingReportingOverflow(p0 & mask)
        let (r1a, c1a) = d1.addingReportingOverflow(p1 & mask)
        let (r1, c1b) = r1a.addingReportingOverflow(c0 ? 1 : 0)
        let c1 = c1a || c1b
        let (r2a, c2a) = d2.addingReportingOverflow(p2 & mask)
        let (r2, c2b) = r2a.addingReportingOverflow(c1 ? 1 : 0)
        let c2 = c2a || c2b
        let r3 = d3 &+ (p3 & mask) &+ (c2 ? 1 : 0)
        return P256Field(r0, r1, r2, r3)
    }

    @inline(always)
    static func double(_ a: P256Field) -> P256Field { add(a, a) }

    /// Montgomery reduction of 512-bit `(t0..t7)` modulo P-256 prime `p` exploiting `-p^{-1} mod 2^64 == 1`.
    @inline(always)
    static func montReduce(
        _ a0: UInt64, _ a1: UInt64, _ a2: UInt64, _ a3: UInt64,
        _ a4: UInt64, _ a5: UInt64, _ a6: UInt64, _ a7: UInt64
    ) -> P256Field {
        var t0 = a0, t1 = a1, t2 = a2, t3 = a3, t4 = a4, t5 = a5, t6 = a6, t7 = a7
        var topCarry: UInt64 = 0

        @inline(always)
        func step(_ x0: UInt64, _ x1: inout UInt64, _ x2: inout UInt64, _ x3: inout UInt64, _ x4: inout UInt64) -> UInt64 {
            // Add x0 * p to (x0, x1, x2, x3, x4). Since p0 = 2^64 - 1, low word cancels to 0 with carry x0 - (x0==0 ? 0 : 1)?
            // Direct UInt128 multiply-accumulate is exact, branchless, and compiles to 3 ARM64 mul/umulh + adds/adcs!
            var acc = UInt128(x0) &+ UInt128(x0) &* UInt128(p0)
            acc = (acc &>> 64) &+ UInt128(x1) &+ UInt128(x0) &* UInt128(p1)
            x1 = UInt64(truncatingIfNeeded: acc)
            acc = (acc &>> 64) &+ UInt128(x2)
            x2 = UInt64(truncatingIfNeeded: acc)
            acc = (acc &>> 64) &+ UInt128(x3) &+ UInt128(x0) &* UInt128(p3)
            x3 = UInt64(truncatingIfNeeded: acc)
            acc = (acc &>> 64) &+ UInt128(x4)
            x4 = UInt64(truncatingIfNeeded: acc)
            return UInt64(truncatingIfNeeded: acc &>> 64)
        }

        let c4 = step(t0, &t1, &t2, &t3, &t4)
        let (t5a, ov5) = t5.addingReportingOverflow(c4); t5 = t5a
        let (t6a, ov6) = t6.addingReportingOverflow(ov5 ? 1 : 0); t6 = t6a
        let (t7a, ov7) = t7.addingReportingOverflow(ov6 ? 1 : 0); t7 = t7a
        topCarry &+= ov7 ? 1 : 0

        let c5 = step(t1, &t2, &t3, &t4, &t5)
        let (t6b, ov6b) = t6.addingReportingOverflow(c5); t6 = t6b
        let (t7b, ov7b) = t7.addingReportingOverflow(ov6b ? 1 : 0); t7 = t7b
        topCarry &+= ov7b ? 1 : 0

        let c6 = step(t2, &t3, &t4, &t5, &t6)
        let (t7c, ov7c) = t7.addingReportingOverflow(c6); t7 = t7c
        topCarry &+= ov7c ? 1 : 0

        let c7 = step(t3, &t4, &t5, &t6, &t7)
        topCarry &+= c7

        // Conditional final subtraction of p
        let (d0, b0) = t4.subtractingReportingOverflow(p0)
        let (d1a, b1a) = t5.subtractingReportingOverflow(p1)
        let (d1, b1b) = d1a.subtractingReportingOverflow(b0 ? 1 : 0)
        let b1 = b1a || b1b
        let (d2a, b2a) = t6.subtractingReportingOverflow(p2)
        let (d2, b2b) = d2a.subtractingReportingOverflow(b1 ? 1 : 0)
        let b2 = b2a || b2b
        let (d3a, b3a) = t7.subtractingReportingOverflow(p3)
        let (d3, b3b) = d3a.subtractingReportingOverflow(b2 ? 1 : 0)
        let borrow: UInt64 = (b3a || b3b) ? 1 : 0

        let useSub = ctMask64(topCarry | (borrow ^ 1))
        return select(mask: useSub, P256Field(d0, d1, d2, d3), P256Field(t4, t5, t6, t7))
    }

    @inline(always)
    static func mul(_ a: P256Field, _ b: P256Field) -> P256Field {
        let a0 = UInt128(a.v0), a1 = UInt128(a.v1), a2 = UInt128(a.v2), a3 = UInt128(a.v3)
        let b0 = UInt128(b.v0), b1 = UInt128(b.v1), b2 = UInt128(b.v2), b3 = UInt128(b.v3)

        var p = a0 &* b0
        let t0 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ a0 &* b1
        var t1 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ a0 &* b2
        var t2 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ a0 &* b3
        var t3 = UInt64(truncatingIfNeeded: p)
        var t4 = UInt64(truncatingIfNeeded: p &>> 64)

        p = UInt128(t1) &+ a1 &* b0
        t1 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ UInt128(t2) &+ a1 &* b1
        t2 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ UInt128(t3) &+ a1 &* b2
        t3 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ UInt128(t4) &+ a1 &* b3
        t4 = UInt64(truncatingIfNeeded: p)
        var t5 = UInt64(truncatingIfNeeded: p &>> 64)

        p = UInt128(t2) &+ a2 &* b0
        t2 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ UInt128(t3) &+ a2 &* b1
        t3 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ UInt128(t4) &+ a2 &* b2
        t4 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ UInt128(t5) &+ a2 &* b3
        t5 = UInt64(truncatingIfNeeded: p)
        var t6 = UInt64(truncatingIfNeeded: p &>> 64)

        p = UInt128(t3) &+ a3 &* b0
        t3 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ UInt128(t4) &+ a3 &* b1
        t4 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ UInt128(t5) &+ a3 &* b2
        t5 = UInt64(truncatingIfNeeded: p)
        p = (p &>> 64) &+ UInt128(t6) &+ a3 &* b3
        t6 = UInt64(truncatingIfNeeded: p)
        let t7 = UInt64(truncatingIfNeeded: p &>> 64)

        return montReduce(t0, t1, t2, t3, t4, t5, t6, t7)
    }

    @inline(always)
    static func square(_ a: P256Field) -> P256Field { mul(a, a) }

    /// Constant-time modular inversion `a^(p - 2) mod p` via short addition chain for P-256.
    static func invert(_ a: P256Field) -> P256Field {
        @inline(always)
        func sqN(_ x: P256Field, _ n: Int) -> P256Field {
            var r = x
            for _ in 0..<n { r = square(r) }
            return r
        }
        // p - 2 = FFFFFFFF00000001 0000000000000000 00000000FFFFFFFF FFFFFFFFFFFFFFFD
        let p2 = mul(square(a), a)           // 2^2 - 1
        let p4 = mul(sqN(p2, 2), p2)         // 2^4 - 1
        let p8 = mul(sqN(p4, 4), p4)         // 2^8 - 1
        let p16 = mul(sqN(p8, 8), p8)        // 2^16 - 1
        let p32 = mul(sqN(p16, 16), p16)     // 2^32 - 1

        var r = sqN(p32, 32)                 // FFFFFFFF 00000000
        r = mul(r, a)                        // FFFFFFFF 00000001
        r = sqN(r, 96)                       // ... 00000000 00000000 00000000
        r = mul(sqN(r, 32), p32)             // ... FFFFFFFF
        r = mul(sqN(r, 32), p32)             // ... FFFFFFFF FFFFFFFF
        r = mul(sqN(r, 16), p16)             // ... FFFF
        r = mul(sqN(r, 8), p8)               // ... FF
        r = mul(sqN(r, 4), p4)               // ... F
        r = sqN(r, 4)                        // shift 4 for 0xD = 0b1101
        r = mul(r, mul(sqN(p2, 2), a))       // * a^13
        return r
    }
}

/// Fast constant-time Jacobian point on NIST P-256 (`a = -3`).
struct P256Point: Sendable {
    var x: P256Field
    var y: P256Field
    var z: P256Field

    static let infinity = P256Point(x: .one, y: .one, z: .zero)
    static let generator = P256Point(x: .gxMont, y: .gyMont, z: .one)

    @inline(always)
    static func select(mask: UInt64, _ a: P256Point, _ b: P256Point) -> P256Point {
        P256Point(
            x: P256Field.select(mask: mask, a.x, b.x),
            y: P256Field.select(mask: mask, a.y, b.y),
            z: P256Field.select(mask: mask, a.z, b.z)
        )
    }

    /// Optimal `a = -3` Jacobian point doubling (`3M + 4S`, complete for infinity since Z=0 -> Z3=0).
    @inline(always)
    static func double(_ p: P256Point) -> P256Point {
        let delta = P256Field.square(p.z)
        let gamma = P256Field.square(p.y)
        let beta = P256Field.mul(p.x, gamma)
        let alpha0 = P256Field.mul(P256Field.sub(p.x, delta), P256Field.add(p.x, delta))
        let alpha = P256Field.add(P256Field.double(alpha0), alpha0) // 3*(X-Z^2)*(X+Z^2)

        let fourBeta = P256Field.double(P256Field.double(beta))
        let x3 = P256Field.sub(P256Field.square(alpha), P256Field.double(fourBeta))
        let z3 = P256Field.sub(P256Field.sub(P256Field.square(P256Field.add(p.y, p.z)), gamma), delta)
        let eightGamma2 = P256Field.double(P256Field.double(P256Field.double(P256Field.square(gamma))))
        let y3 = P256Field.sub(P256Field.mul(alpha, P256Field.sub(fourBeta, x3)), eightGamma2)
        return P256Point(x: x3, y: y3, z: z3)
    }

    /// Constant-time complete Jacobian point addition (handles `P == infinity`, `Q == infinity`, `P == Q`, `P == -Q`).
    @inline(always)
    static func add(_ p: P256Point, _ q: P256Point) -> P256Point {
        let pInf = ctMask64(p.z.isZero ? 1 : 0)
        let qInf = ctMask64(q.z.isZero ? 1 : 0)

        let z1z1 = P256Field.square(p.z)
        let z2z2 = P256Field.square(q.z)
        let u1 = P256Field.mul(p.x, z2z2)
        let u2 = P256Field.mul(q.x, z1z1)
        let s1 = P256Field.mul(p.y, P256Field.mul(q.z, z2z2))
        let s2 = P256Field.mul(q.y, P256Field.mul(p.z, z1z1))

        let h = P256Field.sub(u2, u1)
        let r = P256Field.sub(s2, s1)
        let hZero = ctMask64(h.isZero ? 1 : 0)
        let rZero = ctMask64(r.isZero ? 1 : 0)

        let hh = P256Field.square(h)
        let hhh = P256Field.mul(h, hh)
        let v = P256Field.mul(u1, hh)

        let x3 = P256Field.sub(P256Field.sub(P256Field.square(r), hhh), P256Field.double(v))
        let y3 = P256Field.sub(P256Field.mul(r, P256Field.sub(v, x3)), P256Field.mul(s1, hhh))
        let z3 = P256Field.mul(P256Field.mul(p.z, q.z), h)
        let general = P256Point(x: x3, y: y3, z: z3)

        let doubled = double(p)
        // If h == 0 && r == 0 -> doubled; if h == 0 && r != 0 -> infinity
        let sameX = select(mask: rZero, doubled, .infinity)
        let normal = select(mask: hZero, sameX, general)
        let afterQ = select(mask: qInf, p, normal)
        return select(mask: pInf, q, afterQ)
    }

    /// Constant-time 4-bit windowed scalar multiplication (`scalar` is 32-byte big-endian) under ARM64 DIT.
    static func scalarMulConstantTime(scalar: borrowing Span<UInt8>, base: P256Point) -> P256Point {
        let dit = TimingSafeScope()
        defer { _ = dit }

        var table = InlineArray<16, P256Point>(repeating: .infinity)
        table[1] = base
        for i in 2..<16 {
            table[i] = (i & 1) == 0 ? double(table[i &>> 1]) : add(table[i &- 1], base)
        }

        var acc = P256Point.infinity
        for byteIdx in 0..<32 {
            let b = scalar[byteIdx]
            let hi = Int(b &>> 4)
            let lo = Int(b & 0x0F)

            if byteIdx > 0 {
                acc = double(double(double(double(acc))))
            }
            var selected = P256Point.infinity
            for j in 1..<16 {
                let eq = ctMask64(UInt64(hi ^ j))
                selected = select(mask: ~eq, table[j], selected)
            }
            acc = add(acc, selected)

            acc = double(double(double(double(acc))))
            selected = .infinity
            for j in 1..<16 {
                let eq = ctMask64(UInt64(lo ^ j))
                selected = select(mask: ~eq, table[j], selected)
            }
            acc = add(acc, selected)
        }
        return acc
    }

    /// Validates an uncompressed 65-byte SEC1 public key (`0x04 || X || Y`) lies on P-256.
    static func fromSEC1(_ sec1: borrowing Span<UInt8>) -> P256Point? {
        guard sec1.count == 65, sec1[0] == 0x04,
              let x = P256Field.fromBigEndian(sec1.extracting(1..<33)),
              let y = P256Field.fromBigEndian(sec1.extracting(33..<65))
        else { return nil }
        // y^2 == x^3 - 3x + b
        let lhs = P256Field.square(y)
        let x2 = P256Field.square(x)
        let x3 = P256Field.mul(x2, x)
        let threeX = P256Field.add(P256Field.double(x), x)
        let rhs = P256Field.add(P256Field.sub(x3, threeX), .bMont)
        guard lhs == rhs else { return nil }
        return P256Point(x: x, y: y, z: .one)
    }

    func toAffine() -> (x: P256Field, y: P256Field)? {
        guard !z.isZero else { return nil }
        let zInv = P256Field.invert(z)
        let zInv2 = P256Field.square(zInv)
        let zInv3 = P256Field.mul(zInv2, zInv)
        return (P256Field.mul(x, zInv2), P256Field.mul(y, zInv3))
    }

    func toSEC1() -> [UInt8]? {
        guard let (ax, ay) = toAffine() else { return nil }
        var out = [UInt8](repeating: 0, count: 65)
        out[0] = 0x04
        var ms = out.mutableSpan
        ax.toBigEndian(into: &ms, offset: 1)
        ay.toBigEndian(into: &ms, offset: 33)
        return out
    }
}

enum P256Fast {
    // Group order n = FFFFFFFF00000000 FFFFFFFFFFFFFFFF BCE6FAADA7179E84 F3B9CAC2FC632551
    static let nBytes: InlineArray<32, UInt8> = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    ]

    struct KeyPair: ~Copyable, Sendable {
        var scalar: SymmetricKey
        let publicKeySEC1: [UInt8]
    }

    static func generateKeyPair() -> KeyPair {
        var raw = InlineArray<32, UInt8>(repeating: 0)
        while true {
            var ms = raw.mutableSpan
            fillSecureRandom(&ms)
            // Ensure 1 <= scalar < n
            var nonZero: UInt8 = 0
            for i in 0..<32 { nonZero |= raw[i] }
            guard nonZero != 0 else { continue }
            var lessThanN = false
            for i in 0..<32 {
                if raw[i] < nBytes[i] { lessThanN = true; break }
                if raw[i] > nBytes[i] { break }
            }
            guard lessThanN else { continue }
            let pubPt = P256Point.scalarMulConstantTime(scalar: raw.span, base: .generator)
            if let sec1 = pubPt.toSEC1() {
                let key = SymmetricKey(data: raw.span)
                var zms = raw.mutableSpan
                secureZero(&zms)
                return KeyPair(scalar: key, publicKeySEC1: sec1)
            }
        }
    }

    static func ecdh(scalar: borrowing Span<UInt8>, peerSEC1: borrowing Span<UInt8>) throws(CryptoError) -> SharedSecret {
        guard scalar.count == 32, let peer = P256Point.fromSEC1(peerSEC1) else {
            throw .invalidKeyMaterial
        }
        let sharedPt = P256Point.scalarMulConstantTime(scalar: scalar, base: peer)
        guard let (ax, _) = sharedPt.toAffine() else { throw .invalidKeyMaterial }
        var out = InlineArray<32, UInt8>(repeating: 0)
        var ms = out.mutableSpan
        ax.toBigEndian(into: &ms, offset: 0)
        let ss = SharedSecret(copying: out.span)
        var zms = out.mutableSpan
        secureZero(&zms)
        return ss
    }

    /// Fast ECDSA P-256 verification using 4-limb Montgomery curve arithmetic (`u1*G + u2*Q`).
    static func verifyECDSA(
        r: BigUInt,
        s: BigUInt,
        digest: borrowing Span<UInt8>,
        publicKeySEC1: borrowing Span<UInt8>,
        order: BigUInt,
        orderMont: BigUInt.MontgomeryContext
    ) -> Bool {
        guard !r.isZero, !s.isZero,
              BigUInt.compare(r, order) < 0, BigUInt.compare(s, order) < 0,
              let pub = P256Point.fromSEC1(publicKeySEC1)
        else { return false }

        let take = min(digest.count, 32)
        let z = BigUInt.modulo(BigUInt(bigEndian: digest.extracting(first: take)), order)
        let nMinus2 = BigUInt.sub(order, BigUInt(2))
        let w = orderMont.powMod(s, exp: nMinus2)
        let u1 = orderMont.fromMont(orderMont.mul(orderMont.toMont(z), orderMont.toMont(w)))
        let u2 = orderMont.fromMont(orderMont.mul(orderMont.toMont(r), orderMont.toMont(w)))

        var u1Bytes = InlineArray<32, UInt8>(repeating: 0)
        var u2Bytes = InlineArray<32, UInt8>(repeating: 0)
        do { var ms = u1Bytes.mutableSpan; u1.writeBigEndian(byteCount: 32, into: &ms) }
        do { var ms = u2Bytes.mutableSpan; u2.writeBigEndian(byteCount: 32, into: &ms) }

        let pt = P256Point.add(
            P256Point.scalarMulConstantTime(scalar: u1Bytes.span, base: .generator),
            P256Point.scalarMulConstantTime(scalar: u2Bytes.span, base: pub)
        )
        guard let (ax, _) = pt.toAffine() else { return false }
        var xBytes = InlineArray<32, UInt8>(repeating: 0)
        do { var ms = xBytes.mutableSpan; ax.toBigEndian(into: &ms, offset: 0) }
        let v = BigUInt.modulo(BigUInt(bigEndian: xBytes.span), order)
        return v == r
    }
}
