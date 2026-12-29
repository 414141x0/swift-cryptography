// MLKEM768.swift — Pure Embedded Swift FIPS 202 (Keccak-f[1600], SHA3-256/512, SHAKE128/256)
// and FIPS 203 ML-KEM-768 + IETF X25519MLKEM768 (0x11EC) Hybrid Post-Quantum Key Encapsulation.
// Zero unsafe, zero Apple frameworks, stack InlineArray<256, Int16> NTT arithmetic, hardware DIT.

// MARK: - FIPS 202 Keccak-f[1600] & SHA-3 / SHAKE Sponge

/// Stack-allocated FIPS 202 Keccak-f[1600] sponge supporting SHA3-256, SHA3-512, SHAKE128, and SHAKE256.
public struct KeccakSponge: Sendable {
    private var state = InlineArray<25, UInt64>(repeating: 0)
    private let rate: Int
    private var pos: Int = 0
    private var finalized: Bool = false

    private static let rc: InlineArray<24, UInt64> = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    private static let rho: InlineArray<24, UInt64> = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ]
    private static let piln: InlineArray<24, Int> = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ]

    public init(rateBytes: Int) {
        self.rate = rateBytes
    }

    public static func shake128() -> KeccakSponge { KeccakSponge(rateBytes: 168) }
    public static func shake256() -> KeccakSponge { KeccakSponge(rateBytes: 136) }
    public static func sha3_256() -> KeccakSponge { KeccakSponge(rateBytes: 136) }
    public static func sha3_512() -> KeccakSponge { KeccakSponge(rateBytes: 72) }

    @inline(always)
    private static func rotl64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x &<< n) | (x &>> (64 &- n))
    }

    private mutating func permute() {
        var bc = InlineArray<5, UInt64>(repeating: 0)
        for round in 0..<24 {
            // Theta
            for i in 0..<5 {
                bc[i] = state[i] ^ state[i &+ 5] ^ state[i &+ 10] ^ state[i &+ 15] ^ state[i &+ 20]
            }
            for i in 0..<5 {
                let t = bc[(i &+ 4) % 5] ^ Self.rotl64(bc[(i &+ 1) % 5], 1)
                for j in 0..<5 { state[i &+ j &* 5] ^= t }
            }
            // Rho + Pi
            var t = state[1]
            for i in 0..<24 {
                let j = Self.piln[i]
                bc[0] = state[j]
                state[j] = Self.rotl64(t, Self.rho[i])
                t = bc[0]
            }
            // Chi
            for j in 0..<5 {
                let base = j &* 5
                for i in 0..<5 { bc[i] = state[base &+ i] }
                for i in 0..<5 {
                    state[base &+ i] ^= (~bc[(i &+ 1) % 5]) & bc[(i &+ 2) % 5]
                }
            }
            // Iota
            state[0] ^= Self.rc[round]
        }
    }

    public mutating func absorb(_ data: borrowing Span<UInt8>) {
        var i = 0
        while i < data.count {
            let lane = pos &>> 3
            let shift = UInt64((pos & 7) &<< 3)
            state[lane] ^= UInt64(data[i]) &<< shift
            pos &+= 1
            if pos == rate {
                permute()
                pos = 0
            }
            i &+= 1
        }
    }

    public mutating func absorbByte(_ byte: UInt8) {
        let lane = pos &>> 3
        let shift = UInt64((pos & 7) &<< 3)
        state[lane] ^= UInt64(byte) &<< shift
        pos &+= 1
        if pos == rate {
            permute()
            pos = 0
        }
    }

    public mutating func pad(domainSeparator: UInt8) {
        guard !finalized else { return }
        let lane = pos &>> 3
        let shift = UInt64((pos & 7) &<< 3)
        state[lane] ^= UInt64(domainSeparator) &<< shift
        let lastLane = (rate &- 1) &>> 3
        let lastShift = UInt64(((rate &- 1) & 7) &<< 3)
        state[lastLane] ^= UInt64(0x80) &<< lastShift
        permute()
        pos = 0
        finalized = true
    }

    public mutating func squeeze(into out: inout MutableSpan<UInt8>) {
        for i in 0..<out.count {
            if pos == rate {
                permute()
                pos = 0
            }
            let lane = pos &>> 3
            let shift = UInt64((pos & 7) &<< 3)
            out[i] = UInt8(truncatingIfNeeded: state[lane] &>> shift)
            pos &+= 1
        }
    }

    public static func sha3_256(_ data: borrowing Span<UInt8>) -> InlineArray<32, UInt8> {
        var s = KeccakSponge.sha3_256()
        s.absorb(data)
        s.pad(domainSeparator: 0x06)
        var out = InlineArray<32, UInt8>(repeating: 0)
        var ms = out.mutableSpan
        s.squeeze(into: &ms)
        return out
    }

    public static func sha3_512(_ data: borrowing Span<UInt8>) -> InlineArray<64, UInt8> {
        var s = KeccakSponge.sha3_512()
        s.absorb(data)
        s.pad(domainSeparator: 0x06)
        var out = InlineArray<64, UInt8>(repeating: 0)
        var ms = out.mutableSpan
        s.squeeze(into: &ms)
        return out
    }
}

// MARK: - FIPS 203 ML-KEM-768 (k = 3, q = 3329, n = 256)

/// FIPS 203 ML-KEM-768 post-quantum key encapsulation mechanism in pure Embedded Swift.
///
/// Key sizes:
/// - Encapsulation (public) key: `1,184` bytes
/// - Ciphertext: `1,088` bytes
/// - Shared secret: `32` bytes
public enum MLKEM768 {
    public static let encapsulationKeyByteCount = 1184
    public static let ciphertextByteCount = 1088
    public static let sharedSecretByteCount = 32

    private static let q: Int32 = 3329
    private static let qInv: Int32 = -3327 // q^-1 mod 2^16 (signed)
    private static let montFactor: Int32 = 1353 // 2^32 mod 3329

    // FIPS 203 ζ^BitRev7(i) in Montgomery form (R = 2^16 mod 3329)
    private static let zetas: InlineArray<128, Int16> = [
        -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
         -171,   622,  1577,   182,   962, -1202, -1474,  1468,
          573, -1325,   264,   383,  -829,  1458, -1602,  -130,
         -681,  1017,   732,   608, -1542,   411,  -205, -1571,
         1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
          516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
         -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
         -398,   961, -1508,  -725,   448, -1065,   677, -1275,
        -1103,   430,   555,   843, -1251,   871,  1550,   105,
          422,   587,   177,  -235,  -291,  -460,  1574,  1653,
         -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
        -1590,   644,  -872,   349,   418,   329,  -156,   -75,
          817,  1097,   603,   610,  1322, -1285, -1465,   384,
        -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
        -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
         -108,  -308,   996,   991,   958, -1460,  1522,  1628,
    ]

    struct Poly: Sendable {
        var c = InlineArray<256, Int16>(repeating: 0)
    }

    struct PolyVec: Sendable {
        var v = InlineArray<3, Poly>(repeating: Poly())
    }

    @inline(always)
    private static func montReduce(_ a: Int32) -> Int16 {
        let t = Int32(Int16(truncatingIfNeeded: a &* qInv))
        return Int16(truncatingIfNeeded: (a &- t &* q) &>> 16)
    }

    @inline(always)
    private static func barrettReduce(_ a: Int16) -> Int16 {
        let v: Int32 = 20159 // round(2^26 / 3329)
        let t = (v &* Int32(a) &+ (1 << 25)) &>> 26
        return Int16(truncatingIfNeeded: Int32(a) &- t &* q)
    }

    @inline(always)
    private static func fqMul(_ a: Int16, _ b: Int16) -> Int16 {
        montReduce(Int32(a) &* Int32(b))
    }

    @inline(always)
    private static func csubq(_ a: Int16) -> Int16 {
        var r = a &- 3329
        r &+= (r &>> 15) & 3329
        return r
    }

    @inline(always)
    private static func toPositive(_ a: Int16) -> UInt16 {
        var r = barrettReduce(a)
        r &+= (r &>> 15) & 3329
        return UInt16(csubq(r))
    }

    private static func ntt(_ r: inout Poly) {
        var k = 1
        var len = 128
        while len >= 2 {
            var start = 0
            while start < 256 {
                let zeta = zetas[k]
                k &+= 1
                for j in start..<(start &+ len) {
                    let t = fqMul(zeta, r.c[j &+ len])
                    r.c[j &+ len] = r.c[j] &- t
                    r.c[j] = r.c[j] &+ t
                }
                start &+= 2 &* len
            }
            len &>>= 1
        }
        for i in 0..<256 { r.c[i] = barrettReduce(r.c[i]) }
    }

    private static func invNTT(_ r: inout Poly) {
        let f: Int16 = 512 // R / 128 = 2^16 / 128 (cancels 128x scaling from 7 butterfly layers via fqMul)
        var k = 127
        var len = 2
        while len <= 128 {
            var start = 0
            while start < 256 {
                let zeta = zetas[k]
                k &-= 1
                for j in start..<(start &+ len) {
                    let t = r.c[j]
                    r.c[j] = barrettReduce(t &+ r.c[j &+ len])
                    r.c[j &+ len] = fqMul(zeta, r.c[j &+ len] &- t)
                }
                start &+= 2 &* len
            }
            len &<<= 1
        }
        for i in 0..<256 { r.c[i] = fqMul(r.c[i], f) }
    }

    @inline(always)
    private static func baseMul(_ a0: Int16, _ a1: Int16, _ b0: Int16, _ b1: Int16, _ zeta: Int16) -> (Int16, Int16) {
        let r0 = fqMul(fqMul(a1, b1), zeta) &+ fqMul(a0, b0)
        let r1 = fqMul(a0, b1) &+ fqMul(a1, b0)
        return (r0, r1)
    }

    private static func polyBaseMulAcc(_ acc: inout Poly, _ a: Poly, _ b: Poly) {
        for i in 0..<64 {
            let z = zetas[64 &+ i]
            let (r0, r1) = baseMul(a.c[4 &* i], a.c[4 &* i &+ 1], b.c[4 &* i], b.c[4 &* i &+ 1], z)
            let (r2, r3) = baseMul(a.c[4 &* i &+ 2], a.c[4 &* i &+ 3], b.c[4 &* i &+ 2], b.c[4 &* i &+ 3], 0 &- z)
            acc.c[4 &* i] = barrettReduce(acc.c[4 &* i] &+ r0)
            acc.c[4 &* i &+ 1] = barrettReduce(acc.c[4 &* i &+ 1] &+ r1)
            acc.c[4 &* i &+ 2] = barrettReduce(acc.c[4 &* i &+ 2] &+ r2)
            acc.c[4 &* i &+ 3] = barrettReduce(acc.c[4 &* i &+ 3] &+ r3)
        }
    }

    private static func polyVecDot(_ a: PolyVec, _ b: PolyVec) -> Poly {
        var out = Poly()
        for i in 0..<3 { polyBaseMulAcc(&out, a.v[i], b.v[i]) }
        for i in 0..<256 { out.c[i] = fqMul(out.c[i], Int16(montFactor)) }
        return out
    }

    private static func polyAdd(_ a: Poly, _ b: Poly) -> Poly {
        var r = Poly()
        for i in 0..<256 { r.c[i] = barrettReduce(a.c[i] &+ b.c[i]) }
        return r
    }

    private static func polySub(_ a: Poly, _ b: Poly) -> Poly {
        var r = Poly()
        for i in 0..<256 { r.c[i] = barrettReduce(a.c[i] &- b.c[i]) }
        return r
    }

    /// FIPS 203 `SampleNTT(XOF(rho || j || i))`
    private static func sampleNTT(rho: borrowing Span<UInt8>, j: UInt8, i: UInt8) -> Poly {
        var xof = KeccakSponge.shake128()
        xof.absorb(rho)
        xof.absorbByte(j)
        xof.absorbByte(i)
        xof.pad(domainSeparator: 0x1F)
        var poly = Poly()
        var buf = InlineArray<168, UInt8>(repeating: 0)
        var cnt = 0
        while cnt < 256 {
            var ms = buf.mutableSpan
            xof.squeeze(into: &ms)
            var off = 0
            while off &+ 3 <= 168 && cnt < 256 {
                let d1 = UInt16(buf[off]) | ((UInt16(buf[off &+ 1]) & 0x0F) &<< 8)
                let d2 = (UInt16(buf[off &+ 1]) &>> 4) | (UInt16(buf[off &+ 2]) &<< 4)
                if d1 < 3329 { poly.c[cnt] = Int16(d1); cnt &+= 1 }
                if d2 < 3329 && cnt < 256 { poly.c[cnt] = Int16(d2); cnt &+= 1 }
                off &+= 3
            }
        }
        return poly
    }

    /// FIPS 203 `SamplePolyCBD_2(PRF_2(sigma, nonce))` (eta = 2 for ML-KEM-768)
    private static func sampleCBD2(sigma: borrowing Span<UInt8>, nonce: UInt8) -> Poly {
        var prf = KeccakSponge.shake256()
        prf.absorb(sigma)
        prf.absorbByte(nonce)
        prf.pad(domainSeparator: 0x1F)
        var buf = InlineArray<128, UInt8>(repeating: 0)
        var ms = buf.mutableSpan
        prf.squeeze(into: &ms)

        var poly = Poly()
        for i in 0..<128 {
            let b = buf[i]
            let a0 = Int16((b & 1) &+ ((b &>> 1) & 1))
            let b0 = Int16(((b &>> 2) & 1) &+ ((b &>> 3) & 1))
            let a1 = Int16(((b &>> 4) & 1) &+ ((b &>> 5) & 1))
            let b1 = Int16(((b &>> 6) & 1) &+ ((b &>> 7) & 1))
            poly.c[2 &* i] = a0 &- b0
            poly.c[2 &* i &+ 1] = a1 &- b1
        }
        return poly
    }

    private static func encodePoly12(_ p: Poly, into out: inout [UInt8]) {
        for i in 0..<128 {
            let t0 = toPositive(p.c[2 &* i])
            let t1 = toPositive(p.c[2 &* i &+ 1])
            out.append(UInt8(truncatingIfNeeded: t0))
            out.append(UInt8(truncatingIfNeeded: (t0 &>> 8) | (t1 &<< 4)))
            out.append(UInt8(truncatingIfNeeded: t1 &>> 4))
        }
    }

    /// Decodes 12-bit polynomial; if `strict` is true (FIPS 203 §7.2 encapsulation key validation), rejects any coeff >= q.
    private static func decodePoly12(_ bytes: borrowing Span<UInt8>, offset: Int, strict: Bool) -> Poly? {
        var p = Poly()
        for i in 0..<128 {
            let b0 = UInt16(bytes[offset &+ 3 &* i])
            let b1 = UInt16(bytes[offset &+ 3 &* i &+ 1])
            let b2 = UInt16(bytes[offset &+ 3 &* i &+ 2])
            let c0 = b0 | ((b1 & 0x0F) &<< 8)
            let c1 = (b1 &>> 4) | (b2 &<< 4)
            if strict && (c0 >= 3329 || c1 >= 3329) { return nil }
            p.c[2 &* i] = Int16(c0)
            p.c[2 &* i &+ 1] = Int16(c1)
        }
        return p
    }

    @inline(always)
    private static func compress(_ x: UInt16, bits d: UInt32) -> UInt32 {
        // round((2^d / q) * x) mod 2^d using exact 64-bit integer arithmetic (zero float, constant time)
        let num = (UInt64(x) &<< d) &+ 1664
        return UInt32((num / 3329) & ((1 &<< d) &- 1))
    }

    @inline(always)
    private static func decompress(_ y: UInt32, bits d: UInt32) -> Int16 {
        Int16(((UInt64(y) &* 3329) &+ (1 &<< (d &- 1))) &>> d)
    }

    private static func compressPolyVec10(_ pv: PolyVec, into out: inout [UInt8]) {
        for k in 0..<3 {
            let p = pv.v[k]
            for i in 0..<64 {
                let t0 = compress(toPositive(p.c[4 &* i]), bits: 10)
                let t1 = compress(toPositive(p.c[4 &* i &+ 1]), bits: 10)
                let t2 = compress(toPositive(p.c[4 &* i &+ 2]), bits: 10)
                let t3 = compress(toPositive(p.c[4 &* i &+ 3]), bits: 10)
                out.append(UInt8(truncatingIfNeeded: t0))
                out.append(UInt8(truncatingIfNeeded: (t0 &>> 8) | (t1 &<< 2)))
                out.append(UInt8(truncatingIfNeeded: (t1 &>> 6) | (t2 &<< 4)))
                out.append(UInt8(truncatingIfNeeded: (t2 &>> 4) | (t3 &<< 6)))
                out.append(UInt8(truncatingIfNeeded: t3 &>> 2))
            }
        }
    }

    private static func decompressPolyVec10(_ bytes: borrowing Span<UInt8>) -> PolyVec {
        var pv = PolyVec()
        for k in 0..<3 {
            let base = k &* 320
            for i in 0..<64 {
                let b0 = UInt32(bytes[base &+ 5 &* i])
                let b1 = UInt32(bytes[base &+ 5 &* i &+ 1])
                let b2 = UInt32(bytes[base &+ 5 &* i &+ 2])
                let b3 = UInt32(bytes[base &+ 5 &* i &+ 3])
                let b4 = UInt32(bytes[base &+ 5 &* i &+ 4])
                pv.v[k].c[4 &* i]     = decompress((b0 | (b1 &<< 8)) & 0x3FF, bits: 10)
                pv.v[k].c[4 &* i &+ 1] = decompress(((b1 &>> 2) | (b2 &<< 6)) & 0x3FF, bits: 10)
                pv.v[k].c[4 &* i &+ 2] = decompress(((b2 &>> 4) | (b3 &<< 4)) & 0x3FF, bits: 10)
                pv.v[k].c[4 &* i &+ 3] = decompress(((b3 &>> 6) | (b4 &<< 2)) & 0x3FF, bits: 10)
            }
        }
        return pv
    }

    private static func compressPoly4(_ p: Poly, into out: inout [UInt8]) {
        for i in 0..<128 {
            let t0 = compress(toPositive(p.c[2 &* i]), bits: 4)
            let t1 = compress(toPositive(p.c[2 &* i &+ 1]), bits: 4)
            out.append(UInt8(truncatingIfNeeded: t0 | (t1 &<< 4)))
        }
    }

    private static func decompressPoly4(_ bytes: borrowing Span<UInt8>, offset: Int) -> Poly {
        var p = Poly()
        for i in 0..<128 {
            let b = UInt32(bytes[offset &+ i])
            p.c[2 &* i] = decompress(b & 0x0F, bits: 4)
            p.c[2 &* i &+ 1] = decompress(b &>> 4, bits: 4)
        }
        return p
    }

    private static func polyFromMsg(_ msg: borrowing Span<UInt8>) -> Poly {
        var p = Poly()
        for i in 0..<32 {
            let b = msg[i]
            for j in 0..<8 {
                let mask = Int16(0 &- Int32((b &>> j) & 1))
                p.c[8 &* i &+ j] = mask & 1665 // (q + 1) / 2
            }
        }
        return p
    }

    private static func polyToMsg(_ p: Poly) -> InlineArray<32, UInt8> {
        var msg = InlineArray<32, UInt8>(repeating: 0)
        for i in 0..<32 {
            var byte: UInt8 = 0
            for j in 0..<8 {
                let c = toPositive(p.c[8 &* i &+ j])
                let bit = UInt8(compress(c, bits: 1))
                byte |= bit &<< j
            }
            msg[i] = byte
        }
        return msg
    }

    private static func generateMatrix(rho: borrowing Span<UInt8>, transpose: Bool) -> InlineArray<9, Poly> {
        var a = InlineArray<9, Poly>(repeating: Poly())
        for i in 0..<3 {
            for j in 0..<3 {
                a[i &* 3 &+ j] = transpose
                    ? sampleNTT(rho: rho, j: UInt8(i), i: UInt8(j))
                    : sampleNTT(rho: rho, j: UInt8(j), i: UInt8(i))
            }
        }
        return a
    }

    private static func kPKEEncrypt(ek: borrowing Span<UInt8>, msg: borrowing Span<UInt8>, coins: borrowing Span<UInt8>) -> [UInt8]? {
        guard ek.count == encapsulationKeyByteCount else { return nil }
        var tHat = PolyVec()
        for i in 0..<3 {
            guard let p = decodePoly12(ek, offset: i &* 384, strict: true) else { return nil }
            tHat.v[i] = p
        }
        let rho = ek.extracting(1152..<1184)
        let aT = generateMatrix(rho: rho, transpose: true)

        var r = PolyVec()
        var e1 = PolyVec()
        for i in 0..<3 {
            r.v[i] = sampleCBD2(sigma: coins, nonce: UInt8(i))
            ntt(&r.v[i])
            e1.v[i] = sampleCBD2(sigma: coins, nonce: UInt8(3 &+ i))
        }
        let e2 = sampleCBD2(sigma: coins, nonce: 6)

        var u = PolyVec()
        for i in 0..<3 {
            var row = PolyVec()
            row.v[0] = aT[i &* 3]; row.v[1] = aT[i &* 3 &+ 1]; row.v[2] = aT[i &* 3 &+ 2]
            var ui = polyVecDot(row, r)
            invNTT(&ui)
            u.v[i] = polyAdd(ui, e1.v[i])
        }

        var v = polyVecDot(tHat, r)
        invNTT(&v)
        v = polyAdd(polyAdd(v, e2), polyFromMsg(msg))

        var ct: [UInt8] = []
        ct.reserveCapacity(ciphertextByteCount)
        compressPolyVec10(u, into: &ct)
        compressPoly4(v, into: &ct)
        return ct
    }

    /// Validated 1,184-byte FIPS 203 ML-KEM-768 encapsulation (public) key.
    public struct PublicKey: Equatable, Sendable {
        public let rawRepresentation: [UInt8]

        public init(rawRepresentation bytes: borrowing Span<UInt8>) throws(CryptoError) {
            guard bytes.count == MLKEM768.encapsulationKeyByteCount else { throw .invalidKeyLength }
            // FIPS 203 §7.2 encapsulation key modulus check
            for i in 0..<3 {
                guard MLKEM768.decodePoly12(bytes, offset: i &* 384, strict: true) != nil else {
                    throw .invalidKeyMaterial
                }
            }
            self.rawRepresentation = [UInt8](capacity: bytes.count) { out in
                for i in 0..<bytes.count { out.append(bytes[i]) }
            }
        }

        public var span: Span<UInt8> {
            @_lifetime(borrow self)
            get { rawRepresentation.span }
        }
    }

    /// Single-owner FIPS 203 ML-KEM-768 decapsulation (private) key automatically zeroized via `memset_s` on `deinit`.
    public struct PrivateKey: ~Copyable, Sendable {
        private var sHatEncoded: SymmetricKey // 1152 bytes
        private var zImplicit: SymmetricKey   // 32 bytes (FO implicit rejection seed)
        public let publicKey: PublicKey
        private let ekHash: InlineArray<32, UInt8>

        /// Generates a fresh FIPS 203 ML-KEM-768 key pair from the kernel CSPRNG.
        public init() {
            let d = SymmetricKey(randomByteCount: 32)
            let z = SymmetricKey(randomByteCount: 32)
            self.init(seedD: d.span, seedZ: z.span)
        }

        /// Deterministic FIPS 203 `ML-KEM.KeyGen_internal(d, z)` initializer (supports official NIST KAT vectors).
        public init(seedD d: borrowing Span<UInt8>, seedZ z: borrowing Span<UInt8>) {
            let dit = TimingSafeScope()
            defer { _ = dit }

            // FIPS 203 §7.1: (rho, sigma) = G(d || k) where k = 3
            var dWithK = InlineArray<33, UInt8>(repeating: 0)
            for i in 0..<32 { dWithK[i] = d[i] }
            dWithK[32] = 3
            var gOut = KeccakSponge.sha3_512(dWithK.span)
            var dms = dWithK.mutableSpan; secureZero(&dms)

            var ek: [UInt8] = []
            ek.reserveCapacity(MLKEM768.encapsulationKeyByteCount)
            var dkS: [UInt8] = []
            dkS.reserveCapacity(1152)

            do {
                let rho = gOut.span.extracting(0..<32)
                let sigma = gOut.span.extracting(32..<64)
                let a = MLKEM768.generateMatrix(rho: rho, transpose: false)

                var sHat = PolyVec()
                var eHat = PolyVec()
                for i in 0..<3 {
                    sHat.v[i] = MLKEM768.sampleCBD2(sigma: sigma, nonce: UInt8(i))
                    MLKEM768.ntt(&sHat.v[i])
                    eHat.v[i] = MLKEM768.sampleCBD2(sigma: sigma, nonce: UInt8(3 &+ i))
                    MLKEM768.ntt(&eHat.v[i])
                }

                var tHat = PolyVec()
                for i in 0..<3 {
                    var row = PolyVec()
                    row.v[0] = a[i &* 3]; row.v[1] = a[i &* 3 &+ 1]; row.v[2] = a[i &* 3 &+ 2]
                    tHat.v[i] = MLKEM768.polyAdd(MLKEM768.polyVecDot(row, sHat), eHat.v[i])
                }

                for i in 0..<3 { MLKEM768.encodePoly12(tHat.v[i], into: &ek) }
                for i in 0..<32 { ek.append(rho[i]) }
                for i in 0..<3 { MLKEM768.encodePoly12(sHat.v[i], into: &dkS) }
            }

            self.sHatEncoded = SymmetricKey(data: dkS.span)
            var dkMS = dkS.mutableSpan; secureZero(&dkMS)
            var gms = gOut.mutableSpan; secureZero(&gms)
            self.zImplicit = SymmetricKey(data: z)
            self.ekHash = KeccakSponge.sha3_256(ek.span)
            self.publicKey = try! PublicKey(rawRepresentation: ek.span)
        }

        /// Decapsulates a 1,088-byte ciphertext into a 32-byte ``SharedSecret`` with constant-time implicit rejection.
        public borrowing func decapsulate(_ ciphertext: borrowing Span<UInt8>) throws(CryptoError) -> SharedSecret {
            guard ciphertext.count == MLKEM768.ciphertextByteCount else { throw .invalidKeyLength }
            let dit = TimingSafeScope()
            defer { _ = dit }

            var sHat = PolyVec()
            let sBytes = sHatEncoded.span
            for i in 0..<3 {
                guard let p = MLKEM768.decodePoly12(sBytes, offset: i &* 384, strict: false) else {
                    throw .invalidKeyMaterial
                }
                sHat.v[i] = p
            }

            var u = MLKEM768.decompressPolyVec10(ciphertext)
            let v = MLKEM768.decompressPoly4(ciphertext, offset: 960)
            for i in 0..<3 { MLKEM768.ntt(&u.v[i]) }
            var su = MLKEM768.polyVecDot(sHat, u)
            MLKEM768.invNTT(&su)
            let w = MLKEM768.polySub(v, su)
            var mPrime = MLKEM768.polyToMsg(w)

            // (K', r') = G(m' || H(ek))
            var gIn = InlineArray<64, UInt8>(repeating: 0)
            for i in 0..<32 { gIn[i] = mPrime[i]; gIn[32 &+ i] = ekHash[i] }
            var kr = KeccakSponge.sha3_512(gIn.span)
            var gims = gIn.mutableSpan; secureZero(&gims)

            // K_bar = J(z || c) = SHAKE256(z || c, 32)
            var jXof = KeccakSponge.shake256()
            jXof.absorb(zImplicit.span)
            jXof.absorb(ciphertext)
            jXof.pad(domainSeparator: 0x1F)
            var kBar = InlineArray<32, UInt8>(repeating: 0)
            do { var kms = kBar.mutableSpan; jXof.squeeze(into: &kms) }

            // Re-encrypt m' with r' and perform constant-time FO selection (K' if ct' == c else K_bar)
            let ctPrime = MLKEM768.kPKEEncrypt(
                ek: publicKey.span,
                msg: mPrime.span,
                coins: kr.span.extracting(32..<64)
            )
            var mms = mPrime.mutableSpan; secureZero(&mms)

            let equal: Bool
            if let ctPrime {
                equal = constantTimeEqual(ctPrime.span, ciphertext)
            } else {
                equal = false
            }
            let mask: UInt8 = equal ? 0xFF : 0x00
            var out = InlineArray<32, UInt8>(repeating: 0)
            for i in 0..<32 {
                out[i] = (kr[i] & mask) | (kBar[i] & ~mask)
            }
            let ss = SharedSecret(copying: out.span)
            var oms = out.mutableSpan; secureZero(&oms)
            var krms = kr.mutableSpan; secureZero(&krms)
            var kbms = kBar.mutableSpan; secureZero(&kbms)
            return ss
        }
    }

    /// Single-owner encapsulation output containing the 1,088-byte ciphertext and auto-zeroizing ``SharedSecret``.
    @frozen
    public struct EncapsulationResult: ~Copyable, Sendable {
        public let ciphertext: [UInt8]
        public let sharedSecret: SharedSecret

        public init(ciphertext: [UInt8], sharedSecret: consuming SharedSecret) {
            self.ciphertext = ciphertext
            self.sharedSecret = sharedSecret
        }
    }

    /// Encapsulates a fresh 32-byte shared secret to `publicKey` (returns 1,088-byte ciphertext + ``SharedSecret``).
    public static func encapsulate(publicKey: PublicKey) throws(CryptoError) -> EncapsulationResult {
        let m = SymmetricKey(randomByteCount: 32)
        return try encapsulate(publicKey: publicKey, randomness: m.span)
    }

    /// Deterministic FIPS 203 `ML-KEM.Encaps_internal(ek, m)` (supports official NIST KAT vectors).
    public static func encapsulate(
        publicKey: PublicKey,
        randomness m: borrowing Span<UInt8>
    ) throws(CryptoError) -> EncapsulationResult {
        guard m.count == 32 else { throw .invalidKeyLength }
        let dit = TimingSafeScope()
        defer { _ = dit }

        let hEK = KeccakSponge.sha3_256(publicKey.span)
        var gIn = InlineArray<64, UInt8>(repeating: 0)
        for i in 0..<32 { gIn[i] = m[i]; gIn[32 &+ i] = hEK[i] }
        var kr = KeccakSponge.sha3_512(gIn.span)
        var gims = gIn.mutableSpan; secureZero(&gims)

        guard let ct = kPKEEncrypt(ek: publicKey.span, msg: m, coins: kr.span.extracting(32..<64)) else {
            var krms = kr.mutableSpan; secureZero(&krms)
            throw .invalidKeyMaterial
        }
        let ss = SharedSecret(copying: kr.span.extracting(0..<32))
        var krms = kr.mutableSpan; secureZero(&krms)
        return EncapsulationResult(ciphertext: ct, sharedSecret: ss)
    }
}

// MARK: - IETF X25519MLKEM768 Hybrid Post-Quantum Key Exchange (TLS Group 0x11EC)

/// Hybrid post-quantum key exchange combining FIPS 203 ``MLKEM768`` with RFC 7748 ``Curve25519``
/// (`draft-ietf-tls-ecdhe-mlkem`, TLS NamedGroup `0x11EC`).
///
/// - Client key share: `1,216` bytes (`ML-KEM-768 encapsulationKey (1184) || X25519 publicKey (32)`)
/// - Server key share: `1,120` bytes (`ML-KEM-768 ciphertext (1088) || X25519 publicKey (32)`)
/// - Combined shared secret: `64` bytes (`ML-KEM-768 sharedSecret (32) || X25519 sharedSecret (32)`)
public enum X25519MLKEM768 {
    public static let clientKeyShareByteCount = 1216
    public static let serverKeyShareByteCount = 1120
    public static let sharedSecretByteCount = 64

    /// Client-side ephemeral hybrid key pair (`~Copyable`, auto-wiped via `memset_s` on `deinit`).
    public struct ClientPrivateKey: ~Copyable, Sendable {
        private var mlkem: MLKEM768.PrivateKey
        private var x25519: Curve25519.KeyAgreement.PrivateKey

        public init() {
            self.mlkem = MLKEM768.PrivateKey()
            self.x25519 = Curve25519.KeyAgreement.PrivateKey()
        }

        /// 1,216-byte client key share (`ML-KEM-768 ek || X25519 pub`).
        public var clientKeyShare: [UInt8] {
            let ek = mlkem.publicKey.span
            let xPub = x25519.publicKey
            return [UInt8](capacity: clientKeyShareByteCount) { out in
                for i in 0..<ek.count { out.append(ek[i]) }
                for i in 0..<32 { out.append(xPub.span[i]) }
            }
        }

        /// Decapsulates the 1,120-byte server key share (`ML-KEM-768 ct || X25519 pub`) into the 64-byte hybrid shared secret.
        public borrowing func sharedSecret(serverKeyShare: borrowing Span<UInt8>) throws(CryptoError) -> SharedSecret {
            guard serverKeyShare.count == serverKeyShareByteCount else { throw .invalidKeyLength }
            let ct = serverKeyShare.extracting(0..<1088)
            let serverXPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverKeyShare.extracting(1088..<1120))
            let pqSS = try mlkem.decapsulate(ct)
            let ecSS = try x25519.sharedSecretFromKeyAgreement(with: serverXPub)
            var combined = InlineArray<64, UInt8>(repeating: 0)
            for i in 0..<32 {
                combined[i] = pqSS.span[i]
                combined[32 &+ i] = ecSS.span[i]
            }
            let out = SharedSecret(copying: combined.span)
            var cms = combined.mutableSpan; secureZero(&cms)
            return out
        }
    }

    /// Single-owner server hybrid encapsulation result (`serverKeyShare` 1,120 B + 64-byte auto-zeroizing ``SharedSecret``).
    @frozen
    public struct ServerEncapsulationResult: ~Copyable, Sendable {
        public let serverKeyShare: [UInt8]
        public let sharedSecret: SharedSecret

        public init(serverKeyShare: [UInt8], sharedSecret: consuming SharedSecret) {
            self.serverKeyShare = serverKeyShare
            self.sharedSecret = sharedSecret
        }
    }

    /// Server-side hybrid encapsulation from a 1,216-byte client key share, returning the 1,120-byte server key share + 64-byte shared secret.
    public static func encapsulate(
        clientKeyShare: borrowing Span<UInt8>
    ) throws(CryptoError) -> ServerEncapsulationResult {
        guard clientKeyShare.count == clientKeyShareByteCount else { throw .invalidKeyLength }
        let ek = try MLKEM768.PublicKey(rawRepresentation: clientKeyShare.extracting(0..<1184))
        let clientXPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: clientKeyShare.extracting(1184..<1216))

        let kemRes = try MLKEM768.encapsulate(publicKey: ek)
        let serverXPriv = Curve25519.KeyAgreement.PrivateKey()
        let serverXPub = serverXPriv.publicKey
        let ecSS = try serverXPriv.sharedSecretFromKeyAgreement(with: clientXPub)

        let share = [UInt8](capacity: serverKeyShareByteCount) { out in
            for i in 0..<kemRes.ciphertext.count { out.append(kemRes.ciphertext[i]) }
            for i in 0..<32 { out.append(serverXPub.span[i]) }
        }
        var combined = InlineArray<64, UInt8>(repeating: 0)
        for i in 0..<32 {
            combined[i] = kemRes.sharedSecret.span[i]
            combined[32 &+ i] = ecSS.span[i]
        }
        let ss = SharedSecret(copying: combined.span)
        var cms = combined.mutableSpan; secureZero(&cms)
        return ServerEncapsulationResult(serverKeyShare: share, sharedSecret: ss)
    }
}
