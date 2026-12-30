// AsymmetricVerify.swift — Pure Embedded Swift ECDSA P-256, ECDSA P-384, RSA-PSS, and RSA PKCS#1 v1.5 verification.
// Stack-allocated BigUInt (InlineArray<65, UInt64> — supports up to 4096-bit RSA moduli with zero heap allocation).

// MARK: - Stack BigUInt (Little-Endian 64-bit Limbs, up to 4160 bits)

/// Fixed-capacity stack big unsigned integer supporting up to 4096-bit RSA and 384-bit ECC verification.
public struct BigUInt: Equatable, Sendable {
    /// Little-endian 64-bit words (`w[0]` is least significant).
    var w: InlineArray<65, UInt64>
    /// Number of active limbs (`0` represents zero).
    var len: Int

    public static let zero = BigUInt()
    public static let one: BigUInt = {
        var r = BigUInt()
        r.w[0] = 1
        r.len = 1
        return r
    }()

    public init() {
        self.w = InlineArray<65, UInt64>(repeating: 0)
        self.len = 0
    }

    public init(_ value: UInt64) {
        self.w = InlineArray<65, UInt64>(repeating: 0)
        if value == 0 {
            self.len = 0
        } else {
            self.w[0] = value
            self.len = 1
        }
    }

    /// Parses a big-endian unsigned byte span (skipping leading zeros).
    public init(bigEndian bytes: borrowing Span<UInt8>) {
        self.w = InlineArray<65, UInt64>(repeating: 0)
        self.len = 0
        var start = 0
        while start < bytes.count && bytes[start] == 0 { start &+= 1 }
        let sigBytes = bytes.count &- start
        guard sigBytes > 0 && sigBytes <= 520 else { return }

        var limbIdx = 0
        var pos = bytes.count
        while pos > start && limbIdx < 65 {
            let lo = max(start, pos &- 8)
            var word: UInt64 = 0
            for i in lo..<pos {
                word = (word &<< 8) | UInt64(bytes[i])
            }
            w[limbIdx] = word
            limbIdx &+= 1
            pos = lo
        }
        len = limbIdx
        normalize()
    }

    @inline(always)
    mutating func normalize() {
        while len > 0 && w[len &- 1] == 0 { len &-= 1 }
    }

    public var isZero: Bool { len == 0 }

    /// Bit length of the integer (`0` for zero).
    public var bitLength: Int {
        guard len > 0 else { return 0 }
        let top = w[len &- 1]
        return (len &- 1) &* 64 &+ (64 &- top.leadingZeroBitCount)
    }

    @inline(always)
    func bit(_ index: Int) -> UInt64 {
        let limb = index &>> 6
        guard limb < len else { return 0 }
        return (w[limb] &>> (index & 63)) & 1
    }

    /// Writes the big-endian encoding padded to exactly `byteCount` bytes into `out`.
    public func writeBigEndian(byteCount: Int, into out: inout MutableSpan<UInt8>) {
        for i in 0..<byteCount { out[i] = 0 }
        for i in 0..<byteCount {
            let bitOff = i &* 8
            let limb = bitOff &>> 6
            let shift = bitOff & 63
            if limb < len {
                out[byteCount &- 1 &- i] = UInt8(truncatingIfNeeded: w[limb] &>> shift)
            }
        }
    }

    public static func == (lhs: BigUInt, rhs: BigUInt) -> Bool {
        guard lhs.len == rhs.len else { return false }
        for i in 0..<lhs.len where lhs.w[i] != rhs.w[i] { return false }
        return true
    }

    static func compare(_ a: borrowing BigUInt, _ b: borrowing BigUInt) -> Int {
        if a.len != b.len { return a.len < b.len ? -1 : 1 }
        var i = a.len &- 1
        while i >= 0 {
            if a.w[i] != b.w[i] { return a.w[i] < b.w[i] ? -1 : 1 }
            i &-= 1
        }
        return 0
    }

    static func add(_ a: borrowing BigUInt, _ b: borrowing BigUInt) -> BigUInt {
        var r = BigUInt()
        let n = max(a.len, b.len)
        var carry: UInt64 = 0
        for i in 0..<n {
            let av = i < a.len ? a.w[i] : 0
            let bv = i < b.len ? b.w[i] : 0
            let (s1, c1) = av.addingReportingOverflow(bv)
            let (s2, c2) = s1.addingReportingOverflow(carry)
            r.w[i] = s2
            carry = (c1 || c2) ? 1 : 0
        }
        if carry != 0 && n < 65 {
            r.w[n] = carry
            r.len = n &+ 1
        } else {
            r.len = n
        }
        r.normalize()
        return r
    }

    /// Assumes `a >= b`.
    static func sub(_ a: borrowing BigUInt, _ b: borrowing BigUInt) -> BigUInt {
        var r = BigUInt()
        var borrow: UInt64 = 0
        for i in 0..<a.len {
            let av = a.w[i]
            let bv = i < b.len ? b.w[i] : 0
            let (d1, b1) = av.subtractingReportingOverflow(bv)
            let (d2, b2) = d1.subtractingReportingOverflow(borrow)
            r.w[i] = d2
            borrow = (b1 || b2) ? 1 : 0
        }
        r.len = a.len
        r.normalize()
        return r
    }

    static func modAdd(_ a: borrowing BigUInt, _ b: borrowing BigUInt, mod m: borrowing BigUInt) -> BigUInt {
        let s = add(a, b)
        return compare(s, m) >= 0 ? sub(s, m) : s
    }

    static func modSub(_ a: borrowing BigUInt, _ b: borrowing BigUInt, mod m: borrowing BigUInt) -> BigUInt {
        if compare(a, b) >= 0 { return sub(a, b) }
        return sub(add(a, m), b)
    }

    /// Computes `a mod m` via bit-shifted reduction (clean, exact for any bit width up to 4096).
    static func modulo(_ a: BigUInt, _ m: borrowing BigUInt) -> BigUInt {
        guard !m.isZero else { return .zero }
        if compare(a, m) < 0 { return a }
        var rem = BigUInt()
        var i = a.bitLength &- 1
        while i >= 0 {
            // rem = (rem << 1) | a.bit(i)
            var carry = a.bit(i)
            for j in 0..<rem.len {
                let next = (rem.w[j] &<< 1) | carry
                carry = rem.w[j] &>> 63
                rem.w[j] = next
            }
            if carry != 0 && rem.len < 65 {
                rem.w[rem.len] = carry
                rem.len &+= 1
            }
            if compare(rem, m) >= 0 {
                rem = sub(rem, m)
            }
            i &-= 1
        }
        rem.normalize()
        return rem
    }

    // MARK: Fast Montgomery Multiplication (For Odd Moduli: P-256, P-384, RSA-2048/4096!)

    struct MontgomeryContext: Sendable {
        let mod: BigUInt
        let n: Int           // limb count of mod
        let n0Inv: UInt64    // -mod[0]^(-1) mod 2^64
        let r2Mod: BigUInt   // R^2 mod mod, where R = 2^(64 * n)

        init?(_ mod: BigUInt) {
            guard !mod.isZero, (mod.w[0] & 1) == 1, mod.len <= 64 else { return nil }
            self.mod = mod
            self.n = mod.len

            // Newton-Raphson mod 2^64 for m0^(-1)
            let m0 = mod.w[0]
            var inv = m0
            for _ in 0..<5 { inv = inv &* (2 &- m0 &* inv) }
            self.n0Inv = 0 &- inv

            // Compute R^2 mod mod = 2^(128 * n) mod mod via doubling from 1
            var r2 = BigUInt.one
            let doublings = 128 &* mod.len
            for _ in 0..<doublings {
                r2 = BigUInt.modAdd(r2, r2, mod: mod)
            }
            self.r2Mod = r2
        }

        /// CIOS Montgomery multiplication: `a * b * R^(-1) mod m` in O(n^2) using `UInt128`.
        func mul(_ a: borrowing BigUInt, _ b: borrowing BigUInt) -> BigUInt {
            var t = InlineArray<67, UInt64>(repeating: 0)
            let n = self.n
            let m = self.mod
            let n0 = self.n0Inv

            for i in 0..<n {
                let ai = i < a.len ? a.w[i] : 0
                var carry: UInt64 = 0
                for j in 0..<n {
                    let bj = j < b.len ? b.w[j] : 0
                    let prod = UInt128(ai) &* UInt128(bj) &+ UInt128(t[j]) &+ UInt128(carry)
                    t[j] = UInt64(truncatingIfNeeded: prod)
                    carry = UInt64(truncatingIfNeeded: prod &>> 64)
                }
                let sum1 = UInt128(t[n]) &+ UInt128(carry)
                t[n] = UInt64(truncatingIfNeeded: sum1)
                t[n &+ 1] = UInt64(truncatingIfNeeded: sum1 &>> 64)

                let u = t[0] &* n0
                let p0 = UInt128(u) &* UInt128(m.w[0]) &+ UInt128(t[0])
                carry = UInt64(truncatingIfNeeded: p0 &>> 64)
                for j in 1..<n {
                    let prod = UInt128(u) &* UInt128(m.w[j]) &+ UInt128(t[j]) &+ UInt128(carry)
                    t[j &- 1] = UInt64(truncatingIfNeeded: prod)
                    carry = UInt64(truncatingIfNeeded: prod &>> 64)
                }
                let sEnd = UInt128(t[n]) &+ UInt128(carry)
                t[n &- 1] = UInt64(truncatingIfNeeded: sEnd)
                t[n] = t[n &+ 1] &+ UInt64(truncatingIfNeeded: sEnd &>> 64)
                t[n &+ 1] = 0
            }

            var res = BigUInt()
            for i in 0...n { res.w[i] = t[i] }
            res.len = n &+ 1
            res.normalize()
            if BigUInt.compare(res, m) >= 0 {
                res = BigUInt.sub(res, m)
            }
            return res
        }

        func toMont(_ a: BigUInt) -> BigUInt {
            let reduced = BigUInt.compare(a, mod) >= 0 ? BigUInt.modulo(a, mod) : a
            return mul(reduced, r2Mod)
        }

        func fromMont(_ a: borrowing BigUInt) -> BigUInt {
            mul(a, .one)
        }

        /// Fast modular exponentiation `base^exp mod m` using Montgomery ladder/square-and-multiply.
        func powMod(_ base: BigUInt, exp: borrowing BigUInt) -> BigUInt {
            var acc = toMont(.one)
            let b = toMont(base)
            var i = exp.bitLength &- 1
            while i >= 0 {
                acc = mul(acc, acc)
                if exp.bit(i) != 0 {
                    acc = mul(acc, b)
                }
                i &-= 1
            }
            return fromMont(acc)
        }
    }
}

// MARK: - Short Weierstrass Prime-Order Curve (P-256 & P-384 ECDSA Verification)

/// Shared Jacobian-projective ECDSA verifier for NIST prime curves with `a = -3` (P-256 and P-384).
struct WeierstrassCurve: Sendable {
    let p: BigUInt
    let b: BigUInt
    let n: BigUInt
    let gx: BigUInt
    let gy: BigUInt
    let coordBytes: Int
    let fieldMont: BigUInt.MontgomeryContext
    let orderMont: BigUInt.MontgomeryContext
    let montOne: BigUInt
    let montThree: BigUInt

    init(p: BigUInt, b: BigUInt, n: BigUInt, gx: BigUInt, gy: BigUInt, coordBytes: Int) {
        self.p = p
        self.b = b
        self.n = n
        self.gx = gx
        self.gy = gy
        self.coordBytes = coordBytes
        let fm = BigUInt.MontgomeryContext(p)!
        let om = BigUInt.MontgomeryContext(n)!
        self.fieldMont = fm
        self.orderMont = om
        self.montOne = fm.toMont(.one)
        self.montThree = fm.toMont(BigUInt(3))
    }

    /// Jacobian point `(X, Y, Z)` in Montgomery field representation.
    struct JacPoint {
        var x: BigUInt
        var y: BigUInt
        var z: BigUInt
        var isInfinity: Bool
    }

    func double(_ pt: JacPoint) -> JacPoint {
        if pt.isInfinity || pt.y.isZero { return JacPoint(x: .zero, y: .zero, z: .zero, isInfinity: true) }
        let fm = fieldMont
        let p = self.p
        // Standard a = -3 Jacobian doubling (4M + 4S)
        let delta = fm.mul(pt.z, pt.z)
        let gamma = fm.mul(pt.y, pt.y)
        let beta = fm.mul(pt.x, gamma)
        let xMinusD = BigUInt.modSub(pt.x, delta, mod: p)
        let xPlusD = BigUInt.modAdd(pt.x, delta, mod: p)
        let prod = fm.mul(xMinusD, xPlusD)
        let alpha = BigUInt.modAdd(BigUInt.modAdd(prod, prod, mod: p), prod, mod: p) // 3*(X-Z^2)*(X+Z^2)

        let alphaSq = fm.mul(alpha, alpha)
        let beta2 = BigUInt.modAdd(beta, beta, mod: p)
        let beta4 = BigUInt.modAdd(beta2, beta2, mod: p)
        let beta8 = BigUInt.modAdd(beta4, beta4, mod: p)
        let x3 = BigUInt.modSub(alphaSq, beta8, mod: p)

        let yPlusZ = BigUInt.modAdd(pt.y, pt.z, mod: p)
        let z3 = BigUInt.modSub(BigUInt.modSub(fm.mul(yPlusZ, yPlusZ), gamma, mod: p), delta, mod: p)

        let gammaSq = fm.mul(gamma, gamma)
        let g2 = BigUInt.modAdd(gammaSq, gammaSq, mod: p)
        let g4 = BigUInt.modAdd(g2, g2, mod: p)
        let g8 = BigUInt.modAdd(g4, g4, mod: p)
        let y3 = BigUInt.modSub(fm.mul(alpha, BigUInt.modSub(beta4, x3, mod: p)), g8, mod: p)

        return JacPoint(x: x3, y: y3, z: z3, isInfinity: false)
    }

    func add(_ p1: JacPoint, _ p2: JacPoint) -> JacPoint {
        if p1.isInfinity { return p2 }
        if p2.isInfinity { return p1 }
        let fm = fieldMont
        let p = self.p

        let z1z1 = fm.mul(p1.z, p1.z)
        let z2z2 = fm.mul(p2.z, p2.z)
        let u1 = fm.mul(p1.x, z2z2)
        let u2 = fm.mul(p2.x, z1z1)
        let s1 = fm.mul(p1.y, fm.mul(p2.z, z2z2))
        let s2 = fm.mul(p2.y, fm.mul(p1.z, z1z1))

        if u1 == u2 {
            if s1 == s2 { return double(p1) }
            return JacPoint(x: .zero, y: .zero, z: .zero, isInfinity: true)
        }

        let h = BigUInt.modSub(u2, u1, mod: p)
        let h2 = BigUInt.modAdd(h, h, mod: p)
        let i = fm.mul(h2, h2)
        let j = fm.mul(h, i)
        let rDiff = BigUInt.modSub(s2, s1, mod: p)
        let r = BigUInt.modAdd(rDiff, rDiff, mod: p)
        let v = fm.mul(u1, i)

        let v2 = BigUInt.modAdd(v, v, mod: p)
        let x3 = BigUInt.modSub(BigUInt.modSub(fm.mul(r, r), j, mod: p), v2, mod: p)
        let s1j = fm.mul(s1, j)
        let s1j2 = BigUInt.modAdd(s1j, s1j, mod: p)
        let y3 = BigUInt.modSub(fm.mul(r, BigUInt.modSub(v, x3, mod: p)), s1j2, mod: p)
        let z1PlusZ2 = BigUInt.modAdd(p1.z, p2.z, mod: p)
        let z3 = fm.mul(BigUInt.modSub(BigUInt.modSub(fm.mul(z1PlusZ2, z1PlusZ2), z1z1, mod: p), z2z2, mod: p), h)

        return JacPoint(x: x3, y: y3, z: z3, isInfinity: false)
    }

    func scalarMul(_ k: BigUInt, _ pt: JacPoint) -> JacPoint {
        var acc = JacPoint(x: .zero, y: .zero, z: .zero, isInfinity: true)
        var i = k.bitLength &- 1
        while i >= 0 {
            acc = double(acc)
            if k.bit(i) != 0 { acc = add(acc, pt) }
            i &-= 1
        }
        return acc
    }

    /// The same number of steps for every `k`. But what a step does still depends on it, so whoever can measure the time of many exchanges with the
    /// same key learns something about it. Keys that are used once are fine.
    func scalarMulFixedSteps(_ k: BigUInt, _ pt: JacPoint) -> JacPoint {
        withTimingSafeHardware {
            var r0 = JacPoint(x: .zero, y: .zero, z: .zero, isInfinity: true)
            var r1 = pt
            var i = coordBytes &* 8 &- 1
            while i >= 0 {
                let bit = k.bit(i)
                let sum = add(r0, r1)
                let dbl0 = double(r0)
                let dbl1 = double(r1)
                if bit == 0 {
                    r1 = sum
                    r0 = dbl0
                } else {
                    r0 = sum
                    r1 = dbl1
                }
                i &-= 1
            }
            return r0
        }
    }

    func toAffine(_ pt: JacPoint) -> (x: BigUInt, y: BigUInt)? {
        guard !pt.isInfinity, !pt.z.isZero else { return nil }
        let zAffine = fieldMont.fromMont(pt.z)
        let pMinus2 = BigUInt.sub(p, BigUInt(2))
        let zInv = fieldMont.powMod(zAffine, exp: pMinus2)
        let zInvM = fieldMont.toMont(zInv)
        let zInv2M = fieldMont.mul(zInvM, zInvM)
        let zInv3M = fieldMont.mul(zInv2M, zInvM)
        let xAffine = fieldMont.fromMont(fieldMont.mul(pt.x, zInv2M))
        let yAffine = fieldMont.fromMont(fieldMont.mul(pt.y, zInv3M))
        return (xAffine, yAffine)
    }

    func parseSEC1Point(_ sec1: borrowing Span<UInt8>) -> JacPoint? {
        guard sec1.count == 1 &+ 2 &* coordBytes, sec1[0] == 0x04 else { return nil }
        let qx = BigUInt(bigEndian: sec1.extracting(1..<(1 &+ coordBytes)))
        let qy = BigUInt(bigEndian: sec1.extracting((1 &+ coordBytes)..<(1 &+ 2 &* coordBytes)))
        guard BigUInt.compare(qx, p) < 0, BigUInt.compare(qy, p) < 0 else { return nil }
        let qxM = fieldMont.toMont(qx)
        let qyM = fieldMont.toMont(qy)
        let bM = fieldMont.toMont(b)
        let lhs = fieldMont.mul(qyM, qyM)
        let x3 = fieldMont.mul(fieldMont.mul(qxM, qxM), qxM)
        let threeX = BigUInt.modAdd(BigUInt.modAdd(qxM, qxM, mod: p), qxM, mod: p)
        let rhs = BigUInt.modAdd(BigUInt.modSub(x3, threeX, mod: p), bM, mod: p)
        guard lhs == rhs else { return nil }
        return JacPoint(x: qxM, y: qyM, z: montOne, isInfinity: false)
    }

    func generateECDHKeyPair() -> (scalar: [UInt8], publicKeySEC1: [UInt8]) {
        var dBytes = secureRandomBytes(count: coordBytes)
        var d = BigUInt.modulo(BigUInt(bigEndian: dBytes.span), BigUInt.sub(n, BigUInt(2)))
        d = BigUInt.add(d, .one)
        var dms = dBytes.mutableSpan
        d.writeBigEndian(byteCount: coordBytes, into: &dms)
        let gen = JacPoint(x: fieldMont.toMont(gx), y: fieldMont.toMont(gy), z: montOne, isInfinity: false)
        let pubPt = scalarMulFixedSteps(d, gen)
        let (ax, ay) = toAffine(pubPt)!
        var xb = [UInt8](repeating: 0, count: coordBytes)
        var yb = [UInt8](repeating: 0, count: coordBytes)
        var xms = xb.mutableSpan
        var yms = yb.mutableSpan
        ax.writeBigEndian(byteCount: coordBytes, into: &xms)
        ay.writeBigEndian(byteCount: coordBytes, into: &yms)
        var sec1: [UInt8] = [0x04]
        sec1.reserveCapacity(1 &+ 2 &* coordBytes)
        sec1 += xb
        sec1 += yb
        return (dBytes, sec1)
    }

    func ecdhSharedSecret(scalarBytes: borrowing Span<UInt8>, peerSEC1: borrowing Span<UInt8>) -> [UInt8]? {
        guard let peerPt = parseSEC1Point(peerSEC1) else { return nil }
        let d = BigUInt(bigEndian: scalarBytes)
        guard !d.isZero, BigUInt.compare(d, n) < 0 else { return nil }
        let sharedPt = scalarMulFixedSteps(d, peerPt)
        guard let (ax, _) = toAffine(sharedPt) else { return nil }
        var out = [UInt8](repeating: 0, count: coordBytes)
        var oms = out.mutableSpan
        ax.writeBigEndian(byteCount: coordBytes, into: &oms)
        return out
    }

    func verifyECDSA(
        r: BigUInt,
        s: BigUInt,
        digest: borrowing Span<UInt8>,
        publicKeySEC1: borrowing Span<UInt8>
    ) -> Bool {
        // Validate 1 <= r, s < n
        guard !r.isZero, !s.isZero, BigUInt.compare(r, n) < 0, BigUInt.compare(s, n) < 0 else { return false }
        // Parse uncompressed SEC1 public key: 0x04 || X || Y
        guard publicKeySEC1.count == 1 &+ 2 &* coordBytes, publicKeySEC1[0] == 0x04 else { return false }
        let qx = BigUInt(bigEndian: publicKeySEC1.extracting(1..<(1 &+ coordBytes)))
        let qy = BigUInt(bigEndian: publicKeySEC1.extracting((1 &+ coordBytes)..<(1 &+ 2 &* coordBytes)))
        guard BigUInt.compare(qx, p) < 0, BigUInt.compare(qy, p) < 0 else { return false }

        // Verify Q lies on curve: y^2 == x^3 - 3x + b (mod p)
        let qxM = fieldMont.toMont(qx)
        let qyM = fieldMont.toMont(qy)
        let bM = fieldMont.toMont(b)
        let lhs = fieldMont.mul(qyM, qyM)
        let x3 = fieldMont.mul(fieldMont.mul(qxM, qxM), qxM)
        let threeX = BigUInt.modAdd(BigUInt.modAdd(qxM, qxM, mod: p), qxM, mod: p)
        let rhs = BigUInt.modAdd(BigUInt.modSub(x3, threeX, mod: p), bM, mod: p)
        guard lhs == rhs else { return false }

        // Left-most coordBytes of digest -> z mod n
        let take = min(digest.count, coordBytes)
        let z = BigUInt.modulo(BigUInt(bigEndian: digest.extracting(first: take)), n)

        // w = s^(-1) mod n = s^(n-2) mod n
        let nMinus2 = BigUInt.sub(n, BigUInt(2))
        let w = orderMont.powMod(s, exp: nMinus2)
        let u1 = orderMont.fromMont(orderMont.mul(orderMont.toMont(z), orderMont.toMont(w)))
        let u2 = orderMont.fromMont(orderMont.mul(orderMont.toMont(r), orderMont.toMont(w)))

        let gen = JacPoint(x: fieldMont.toMont(gx), y: fieldMont.toMont(gy), z: montOne, isInfinity: false)
        let pub = JacPoint(x: qxM, y: qyM, z: montOne, isInfinity: false)
        let pt = add(scalarMul(u1, gen), scalarMul(u2, pub))
        guard !pt.isInfinity, !pt.z.isZero else { return false }

        // Affine x = X / Z^2 mod p
        let zAffine = fieldMont.fromMont(pt.z)
        let pMinus2 = BigUInt.sub(p, BigUInt(2))
        let zInv = fieldMont.powMod(zAffine, exp: pMinus2)
        let zInvM = fieldMont.toMont(zInv)
        let zInv2M = fieldMont.mul(zInvM, zInvM)
        let xAffine = fieldMont.fromMont(fieldMont.mul(pt.x, zInv2M))
        let v = BigUInt.modulo(xAffine, n)
        return v == r
    }
}

/// Parses a strict ASN.1 DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`.
public func parseDERECDSASignature(_ der: borrowing Span<UInt8>) -> (r: BigUInt, s: BigUInt)? {
    guard der.count >= 8, der[0] == 0x30 else { return nil }
    var pos = 1
    guard let (seqLen, nextPos) = parseDERLength(der, at: pos) else { return nil }
    pos = nextPos
    let seqEnd = pos &+ seqLen
    guard seqEnd == der.count else { return nil }

    guard pos < seqEnd, der[pos] == 0x02 else { return nil }
    pos &+= 1
    guard let (rLen, rStart) = parseDERLength(der, at: pos), rLen > 0, rStart &+ rLen <= seqEnd else { return nil }
    let r = BigUInt(bigEndian: der.extracting(rStart..<(rStart &+ rLen)))
    pos = rStart &+ rLen

    guard pos < seqEnd, der[pos] == 0x02 else { return nil }
    pos &+= 1
    guard let (sLen, sStart) = parseDERLength(der, at: pos), sLen > 0, sStart &+ sLen == seqEnd else { return nil }
    let s = BigUInt(bigEndian: der.extracting(sStart..<(sStart &+ sLen)))
    return (r, s)
}

func parseDERLength(_ bytes: borrowing Span<UInt8>, at pos: Int) -> (length: Int, nextOffset: Int)? {
    guard pos < bytes.count else { return nil }
    let first = Int(bytes[pos])
    if first < 0x80 { return (first, pos &+ 1) }
    let count = first & 0x7F
    guard count > 0, count <= 4, pos &+ 1 &+ count <= bytes.count else { return nil }
    guard bytes[pos &+ 1] != 0 else { return nil }
    var len = 0
    for i in 0..<count {
        len = (len &<< 8) | Int(bytes[pos &+ 1 &+ i])
    }
    guard len >= 0x80 else { return nil }
    return (len, pos &+ 1 &+ count)
}

/// NIST FIPS 186-4 ECDSA P-256 verification.
public enum P256 {
    private static let curve: WeierstrassCurve = {
        func hex(_ s: String) -> BigUInt {
            let b = decodeHex(s)
            return BigUInt(bigEndian: b.span)
        }
        return WeierstrassCurve(
            p: hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
            b: hex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"),
            n: hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
            gx: hex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
            gy: hex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"),
            coordBytes: 32
        )
    }()

    /// Verifies an ASN.1 DER signature over a digest, of any hash.
    public static func verifyDER(signature: borrowing Span<UInt8>, digest: borrowing Span<UInt8>, publicKeySEC1: borrowing Span<UInt8>) -> Bool {
        guard let (r, s) = parseDERECDSASignature(signature) else { return false }
        return P256Fast.verifyECDSA(r: r, s: s, digest: digest, publicKeySEC1: publicKeySEC1, order: curve.n, orderMont: curve.orderMont)
    }

    /// Verifies an ASN.1 DER ECDSA P-256 signature over `message` (hashed with SHA-256) using the 4-limb Montgomery engine.
    public static func verifyDER(
        signature: borrowing Span<UInt8>,
        message: borrowing Span<UInt8>,
        publicKeySEC1: borrowing Span<UInt8>
    ) -> Bool {
        guard let (r, s) = parseDERECDSASignature(signature) else { return false }
        let digest = SHA256.hash(data: message)
        return P256Fast.verifyECDSA(r: r, s: s, digest: digest.span, publicKeySEC1: publicKeySEC1, order: curve.n, orderMont: curve.orderMont)
    }

    /// Verifies a raw 64-byte `(r || s)` ECDSA P-256 signature over a precomputed `digest` using the 4-limb Montgomery engine.
    public static func verifyRaw(
        signature64: borrowing Span<UInt8>,
        digest: borrowing Span<UInt8>,
        publicKeySEC1: borrowing Span<UInt8>
    ) -> Bool {
        guard signature64.count == 64 else { return false }
        let r = BigUInt(bigEndian: signature64.extracting(0..<32))
        let s = BigUInt(bigEndian: signature64.extracting(32..<64))
        return P256Fast.verifyECDSA(r: r, s: s, digest: digest, publicKeySEC1: publicKeySEC1, order: curve.n, orderMont: curve.orderMont)
    }

    /// NIST P-256 (`secp256r1`) ECDHE key agreement for TLS 1.3 group `0x0017` backed by the 4-limb Montgomery engine.
    public enum KeyAgreement {
        /// Ephemeral NIST P-256 private key automatically wiped via `memset_s` on `deinit`.
        public struct PrivateKey: ~Copyable, Sendable {
            private var scalar: SymmetricKey
            /// Uncompressed 65-byte SEC1 public key (`0x04 || X || Y`).
            public let publicKeySEC1: [UInt8]

            public init() {
                let pair = P256Fast.generateKeyPair()
                self.scalar = pair.scalar
                self.publicKeySEC1 = pair.publicKeySEC1
            }

            /// Computes the 32-byte ECDH shared secret (`x`-coordinate) with a peer's uncompressed SEC1 public key.
            public borrowing func sharedSecret(withPeerSEC1 peerSEC1: borrowing Span<UInt8>) throws(CryptoError) -> SharedSecret {
                try P256Fast.ecdh(scalar: scalar.span, peerSEC1: peerSEC1)
            }

            public mutating func zeroize() {
                scalar.zeroize()
            }
        }
    }
}

/// NIST FIPS 186-4 ECDSA P-384 verification & ECDHE key agreement.
public enum P384 {
    private static let curve: WeierstrassCurve = {
        func hex(_ s: String) -> BigUInt {
            let b = decodeHex(s)
            return BigUInt(bigEndian: b.span)
        }
        return WeierstrassCurve(
            p: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"),
            b: hex("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF"),
            n: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973"),
            gx: hex("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7"),
            gy: hex("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F"),
            coordBytes: 48
        )
    }()

    /// Verifies an ASN.1 DER signature over a digest, of any hash.
    public static func verifyDER(signature: borrowing Span<UInt8>, digest: borrowing Span<UInt8>, publicKeySEC1: borrowing Span<UInt8>) -> Bool {
        guard let (r, s) = parseDERECDSASignature(signature) else { return false }
        return curve.verifyECDSA(r: r, s: s, digest: digest, publicKeySEC1: publicKeySEC1)
    }

    /// Verifies an ASN.1 DER ECDSA P-384 signature over `message` (hashed with SHA-384).
    public static func verifyDER(
        signature: borrowing Span<UInt8>,
        message: borrowing Span<UInt8>,
        publicKeySEC1: borrowing Span<UInt8>
    ) -> Bool {
        guard let (r, s) = parseDERECDSASignature(signature) else { return false }
        let digest = SHA384.hash(data: message)
        return curve.verifyECDSA(r: r, s: s, digest: digest.span, publicKeySEC1: publicKeySEC1)
    }

    /// NIST P-384 (`secp384r1`) ECDHE key agreement for TLS 1.3 group `0x0018`.
    ///
    /// > Important: Unlike the others, this one isn't constant-time. Use a key for one exchange only, or take ``P256`` or ``Curve25519``.
    public enum KeyAgreement {
        /// Ephemeral NIST P-384 private key automatically wiped via `memset_s` on `deinit`.
        public struct PrivateKey: ~Copyable, Sendable {
            private var scalar: SymmetricKey
            /// Uncompressed 97-byte SEC1 public key (`0x04 || X || Y`).
            public let publicKeySEC1: [UInt8]

            public init() {
                var pair = P384.curve.generateECDHKeyPair()
                self.scalar = SymmetricKey(data: pair.scalar.span)
                var ms = pair.scalar.mutableSpan; secureZero(&ms)
                self.publicKeySEC1 = pair.publicKeySEC1
            }

            /// Computes the 48-byte ECDH shared secret (`x`-coordinate) with a peer's uncompressed SEC1 public key.
            public borrowing func sharedSecret(withPeerSEC1 peerSEC1: borrowing Span<UInt8>) throws(CryptoError) -> SharedSecret {
                guard var raw = P384.curve.ecdhSharedSecret(scalarBytes: scalar.span, peerSEC1: peerSEC1),
                      raw.count == 48
                else { throw .invalidKeyMaterial }
                let secret = SharedSecret(copying: raw.span)
                var rms = raw.mutableSpan; secureZero(&rms)
                return secret
            }

            public mutating func zeroize() {
                scalar.zeroize()
            }
        }
    }
}

// MARK: - RSA-PSS & RSA PKCS#1 v1.5 Verification (RFC 8017, up to 4096-bit)

/// Hash algorithm selector for RSA signature verification.
public enum RSAHashAlgorithm: UInt8, Sendable {
    case sha256 = 0
    case sha384 = 1
    case sha512 = 2
}

/// RFC 8017 RSA-PSS (TLS 1.3 `CertificateVerify`) and RSA PKCS#1 v1.5 (X.509 chains) verifier.
public enum RSA {
    /// Shorter keys are refused. 1,024 bits can be broken with a lot of money.
    public static let minimumBits = 2048

    /// Parses an ASN.1 DER `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
    public static func parsePublicKeyDER(_ der: borrowing Span<UInt8>) -> (modulus: BigUInt, exponent: BigUInt, modulusBytes: Int)? {
        guard der.count >= 8, der[0] == 0x30 else { return nil }
        guard let (_, seqStart) = parseDERLength(der, at: 1) else { return nil }
        var pos = seqStart
        guard pos < der.count, der[pos] == 0x02 else { return nil }
        guard let (nLen, nStart) = parseDERLength(der, at: pos &+ 1), nStart &+ nLen <= der.count else { return nil }
        let nSpan = der.extracting(nStart..<(nStart &+ nLen))
        let modulus = BigUInt(bigEndian: nSpan)
        pos = nStart &+ nLen

        guard pos < der.count, der[pos] == 0x02 else { return nil }
        guard let (eLen, eStart) = parseDERLength(der, at: pos &+ 1), eStart &+ eLen <= der.count else { return nil }
        let exponent = BigUInt(bigEndian: der.extracting(eStart..<(eStart &+ eLen)))
        let modBytes = (modulus.bitLength &+ 7) / 8
        // With an exponent of 1 everything is its own signature, and with a very long one a check takes forever.
        guard modulus.bitLength >= minimumBits, modBytes <= 512, exponent.len == 1, exponent.w[0] >= 3, exponent.w[0] & 1 == 1 else { return nil }
        return (modulus, exponent, modBytes)
    }

    private static func hashBytes(_ data: borrowing Span<UInt8>, alg: RSAHashAlgorithm) -> [UInt8] {
        var out: [UInt8] = []
        switch alg {
        case .sha256: SHA256.hash(data: data).copyBytes(into: &out)
        case .sha384: SHA384.hash(data: data).copyBytes(into: &out)
        case .sha512: SHA512.hash(data: data).copyBytes(into: &out)
        }
        return out
    }

    private static func mgf1(seed: borrowing Span<UInt8>, length: Int, alg: RSAHashAlgorithm) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(length &+ 64)
        var counter: UInt32 = 0
        var input = [UInt8](repeating: 0, count: seed.count &+ 4)
        for i in 0..<seed.count { input[i] = seed[i] }
        while out.count < length {
            input[seed.count] = UInt8(truncatingIfNeeded: counter &>> 24)
            input[seed.count &+ 1] = UInt8(truncatingIfNeeded: counter &>> 16)
            input[seed.count &+ 2] = UInt8(truncatingIfNeeded: counter &>> 8)
            input[seed.count &+ 3] = UInt8(truncatingIfNeeded: counter)
            let block = hashBytes(input.span, alg: alg)
            let need = min(block.count, length &- out.count)
            for i in 0..<need { out.append(block[i]) }
            counter &+= 1
        }
        return out
    }

    /// Verifies an RFC 8017 RSASSA-PSS signature (used by TLS 1.3 `rsa_pss_rsae_sha256` / `sha384`).
    public static func verifyPSS(
        signature: borrowing Span<UInt8>,
        message: borrowing Span<UInt8>,
        publicKeyDER: borrowing Span<UInt8>,
        hash: RSAHashAlgorithm
    ) -> Bool {
        guard let (modulus, exponent, k) = parsePublicKeyDER(publicKeyDER),
              signature.count == k,
              let mont = BigUInt.MontgomeryContext(modulus)
        else { return false }

        let sInt = BigUInt(bigEndian: signature)
        guard BigUInt.compare(sInt, modulus) < 0 else { return false }

        let mInt = mont.powMod(sInt, exp: exponent)
        var em = [UInt8](repeating: 0, count: k)
        var emMS = em.mutableSpan
        mInt.writeBigEndian(byteCount: k, into: &emMS)

        let mHash = hashBytes(message, alg: hash)
        let hLen = mHash.count
        let sLen = hLen // TLS 1.3 mandates saltLen == hashLen
        let emBits = modulus.bitLength &- 1
        let emLen = (emBits &+ 7) / 8
        let offset = k &- emLen
        guard offset == 0 || em[0] == 0 else { return false }
        guard emLen >= hLen &+ sLen &+ 2 else { return false }
        guard em[offset &+ emLen &- 1] == 0xBC else { return false }

        let emConst = em
        let dbLen = emLen &- hLen &- 1
        let maskedDB = emConst.span.extracting(offset..<(offset &+ dbLen))
        let hSpan = emConst.span.extracting((offset &+ dbLen)..<(offset &+ dbLen &+ hLen))

        let topMaskBits = 8 &* emLen &- emBits
        if topMaskBits > 0 && (maskedDB[0] & (0xFF &<< (8 &- topMaskBits))) != 0 { return false }

        let dbMask = mgf1(seed: hSpan, length: dbLen, alg: hash)
        var db = [UInt8](repeating: 0, count: dbLen)
        for i in 0..<dbLen { db[i] = maskedDB[i] ^ dbMask[i] }
        if topMaskBits > 0 { db[0] &= (0xFF &>> topMaskBits) }

        let psLen = dbLen &- sLen &- 1
        for i in 0..<psLen { if db[i] != 0 { return false } }
        guard db[psLen] == 0x01 else { return false }

        var mPrime = [UInt8](repeating: 0, count: 8 &+ hLen &+ sLen)
        for i in 0..<hLen { mPrime[8 &+ i] = mHash[i] }
        for i in 0..<sLen { mPrime[8 &+ hLen &+ i] = db[psLen &+ 1 &+ i] }
        let hPrime = hashBytes(mPrime.span, alg: hash)
        return constantTimeEqual(hPrime.span, hSpan)
    }

    /// Verifies an RFC 8017 RSASSA-PKCS1-v1_5 signature (used by X.509 certificate chains).
    public static func verifyPKCS1v15(
        signature: borrowing Span<UInt8>,
        message: borrowing Span<UInt8>,
        publicKeyDER: borrowing Span<UInt8>,
        hash: RSAHashAlgorithm
    ) -> Bool {
        guard let (modulus, exponent, k) = parsePublicKeyDER(publicKeyDER),
              signature.count == k,
              let mont = BigUInt.MontgomeryContext(modulus)
        else { return false }

        let sInt = BigUInt(bigEndian: signature)
        guard BigUInt.compare(sInt, modulus) < 0 else { return false }

        let mInt = mont.powMod(sInt, exp: exponent)
        var em = [UInt8](repeating: 0, count: k)
        var emMS = em.mutableSpan
        mInt.writeBigEndian(byteCount: k, into: &emMS)

        let digest = hashBytes(message, alg: hash)
        let prefix: [UInt8] = switch hash {
        case .sha256: [0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20]
        case .sha384: [0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30]
        case .sha512: [0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40]
        }

        let tLen = prefix.count &+ digest.count
        guard k >= tLen &+ 11 else { return false }
        let psLen = k &- tLen &- 3

        var expected = [UInt8](repeating: 0xFF, count: k)
        expected[0] = 0x00
        expected[1] = 0x01
        expected[2 &+ psLen] = 0x00
        for i in 0..<prefix.count { expected[3 &+ psLen &+ i] = prefix[i] }
        for i in 0..<digest.count { expected[3 &+ psLen &+ prefix.count &+ i] = digest[i] }
        return constantTimeEqual(em.span, expected.span)
    }
}

/// Decodes a hexadecimal ASCII string into bytes (internal utility + public test helper).
public func decodeHex(_ hex: String) -> [UInt8] {
    let s = hex.utf8Span.span
    var out: [UInt8] = []
    out.reserveCapacity(s.count / 2)
    @inline(always)
    func nibble(_ b: UInt8) -> UInt8? {
        if b >= 0x30 && b <= 0x39 { return b &- 0x30 }
        if b >= 0x61 && b <= 0x66 { return b &- 0x61 &+ 10 }
        if b >= 0x41 && b <= 0x46 { return b &- 0x41 &+ 10 }
        return nil
    }
    var i = 0
    while i &+ 1 < s.count {
        if let hi = nibble(s[i]), let lo = nibble(s[i &+ 1]) {
            out.append((hi &<< 4) | lo)
            i &+= 2
        } else {
            i &+= 1
        }
    }
    return out
}
