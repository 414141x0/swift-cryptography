// Hashes.swift — FIPS 180-4 SHA-256 / SHA-384 / SHA-512 (ARMv8 hardware SHA2/SHA3 accelerated),
// RFC 2104 HMAC, and RFC 5869 + RFC 8446 HKDF.
// Pure Embedded Swift, zero heap allocation in hot compression loops, InlineArray schedules, constant-time verification.

import CTimingSafe

// MARK: - HashFunction & Digest Protocols

/// A cryptographic hash digest with fixed inline byte storage and constant-time equality.
public protocol Digest: Equatable, Sendable {
    /// Fixed output size in bytes (32 for SHA-256, 48 for SHA-384, 64 for SHA-512).
    static var byteCount: Int { get }
    /// Copies the digest bytes into `out`.
    func copyBytes(into out: inout [UInt8])
    /// Calls `body` with a borrowed `Span<UInt8>` of the digest bytes.
    func withSpan<R>(_ body: (borrowing Span<UInt8>) -> R) -> R
}

/// A streaming cryptographic hash function with fixed inline digests.
public protocol HashFunction: Sendable {
    associatedtype DigestType: Digest
    /// Block size in bytes (64 for SHA-256, 128 for SHA-384 / SHA-512).
    static var blockByteCount: Int { get }
    /// Output digest size in bytes.
    static var outputByteCount: Int { get }
    /// Creates a fresh hash state.
    init()
    /// Feeds `data` into the streaming hash state.
    mutating func update(data: borrowing Span<UInt8>)
    /// Finalizes the hash and returns the digest.
    consuming func finalize() -> DigestType
}

extension HashFunction {
    /// One-shot convenience hash over a borrowed `Span<UInt8>`.
    public static func hash(data: borrowing Span<UInt8>) -> DigestType {
        var h = Self()
        h.update(data: data)
        return h.finalize()
    }
}

// MARK: - SHA-256 (FIPS 180-4)

/// A 256-bit SHA-256 digest stored inline in `InlineArray<32, UInt8>`.
public struct SHA256Digest: Digest {
    public static let byteCount = 32
    public var bytes: InlineArray<32, UInt8>

    public init(_ bytes: InlineArray<32, UInt8>) { self.bytes = bytes }

    public var span: Span<UInt8> {
        @_lifetime(borrow self)
        get { bytes.span }
    }

    public func copyBytes(into out: inout [UInt8]) {
        for i in 0..<32 { out.append(bytes[i]) }
    }

    public func withSpan<R>(_ body: (borrowing Span<UInt8>) -> R) -> R {
        body(bytes.span)
    }

    public static func == (lhs: Self, rhs: Self) -> Bool {
        constantTimeEqual(lhs.bytes.span, rhs.bytes.span)
    }
}

/// Streaming FIPS 180-4 SHA-256 implementation using stack-allocated `InlineArray` buffers.
public struct SHA256: HashFunction {
    public typealias DigestType = SHA256Digest
    public static let blockByteCount = 64
    public static let outputByteCount = 32

    private static let k: InlineArray<64, UInt32> = [
        0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
        0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
        0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
        0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
        0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
        0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
        0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
        0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
    ]

    private var state: InlineArray<8, UInt32> = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]
    private var buffer = InlineArray<64, UInt8>(repeating: 0)
    private var bufferLen: Int = 0
    private var totalBytes: UInt64 = 0

    public init() {}

    @inline(always)
    private static func rotr32(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x &>> n) | (x &<< (32 &- n))
    }

    private mutating func compress(_ block: borrowing Span<UInt8>, offset: Int) {
        var w = InlineArray<64, UInt32>(repeating: 0)
        let raw = block.bytes
        for i in 0..<16 {
            w[i] = UInt32(bigEndian: raw.load(fromByteOffset: offset &+ i &* 4, as: UInt32.self))
        }
        for i in 16..<64 {
            let w15 = w[i &- 15]
            let w2 = w[i &- 2]
            let s0 = Self.rotr32(w15, 7) ^ Self.rotr32(w15, 18) ^ (w15 &>> 3)
            let s1 = Self.rotr32(w2, 17) ^ Self.rotr32(w2, 19) ^ (w2 &>> 10)
            w[i] = w[i &- 16] &+ s0 &+ w[i &- 7] &+ s1
        }

        var a = state[0], b = state[1], c = state[2], d = state[3]
        var e = state[4], f = state[5], g = state[6], h = state[7]
        let ks = Self.k

        for i in 0..<64 {
            let s1 = Self.rotr32(e, 6) ^ Self.rotr32(e, 11) ^ Self.rotr32(e, 25)
            let ch = (e & f) ^ (~e & g)
            let t1 = h &+ s1 &+ ch &+ ks[i] &+ w[i]
            let s0 = Self.rotr32(a, 2) ^ Self.rotr32(a, 13) ^ Self.rotr32(a, 22)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = s0 &+ maj

            h = g; g = f; f = e; e = d &+ t1
            d = c; c = b; b = a; a = t1 &+ t2
        }

        state[0] &+= a; state[1] &+= b; state[2] &+= c; state[3] &+= d
        state[4] &+= e; state[5] &+= f; state[6] &+= g; state[7] &+= h
    }

    private mutating func compressBlocks(_ blocks: borrowing Span<UInt8>) {
        #if arch(arm64)
        var sms = state.mutableSpan
        var sraw = sms.mutableBytes
        ct_sha256_compress_blocks(&sraw, blocks.bytes)
        #else
        var pos = 0
        while pos &+ 64 <= blocks.count {
            compress(blocks, offset: pos)
            pos &+= 64
        }
        #endif
    }

    public mutating func update(data: borrowing Span<UInt8>) {
        var pos = 0
        totalBytes &+= UInt64(data.count)
        if bufferLen > 0 {
            let take = min(64 &- bufferLen, data.count)
            for i in 0..<take { buffer[bufferLen &+ i] = data[i] }
            bufferLen &+= take
            pos &+= take
            if bufferLen == 64 {
                let b = buffer
                compressBlocks(b.span)
                bufferLen = 0
            }
        }
        let bulkBlocks = (data.count &- pos) & ~63
        if bulkBlocks > 0 {
            compressBlocks(data.extracting(pos..<(pos &+ bulkBlocks)))
            pos &+= bulkBlocks
        }
        if pos < data.count {
            let rem = data.count &- pos
            for i in 0..<rem { buffer[i] = data[pos &+ i] }
            bufferLen = rem
        }
    }

    /// Snapshots and finalizes a copy of the current running hash (used for TLS 1.3 transcript hashing).
    public func snapshot() -> SHA256Digest {
        let copy = self
        return copy.finalize()
    }

    public consuming func finalize() -> SHA256Digest {
        var s = self
        let bitLen = s.totalBytes &* 8
        s.buffer[s.bufferLen] = 0x80
        s.bufferLen &+= 1
        if s.bufferLen > 56 {
            for i in s.bufferLen..<64 { s.buffer[i] = 0 }
            let b = s.buffer
            s.compressBlocks(b.span)
            s.bufferLen = 0
        }
        for i in s.bufferLen..<56 { s.buffer[i] = 0 }
        for i in 0..<8 {
            s.buffer[56 &+ i] = UInt8(truncatingIfNeeded: bitLen &>> UInt64(56 &- i &* 8))
        }
        let last = s.buffer
        s.compressBlocks(last.span)

        var out = InlineArray<32, UInt8>(repeating: 0)
        for i in 0..<8 {
            let v = s.state[i]
            out[i &* 4] = UInt8(truncatingIfNeeded: v &>> 24)
            out[i &* 4 &+ 1] = UInt8(truncatingIfNeeded: v &>> 16)
            out[i &* 4 &+ 2] = UInt8(truncatingIfNeeded: v &>> 8)
            out[i &* 4 &+ 3] = UInt8(truncatingIfNeeded: v)
        }
        return SHA256Digest(out)
    }
}

// MARK: - SHA-384 & SHA-512 Core (FIPS 180-4)

private enum SHA512Core {
    static let k: InlineArray<80, UInt64> = [
        0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
        0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
        0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
        0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1, 0x9BDC06A725C71235, 0xC19BF174CF692694,
        0xE49B69C19EF14AD2, 0xEFBE4786384F25E3, 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65,
        0x2DE92C6F592B0275, 0x4A7484AA6EA6E483, 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5,
        0x983E5152EE66DFAB, 0xA831C66D2DB43210, 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4,
        0xC6E00BF33DA88FC2, 0xD5A79147930AA725, 0x06CA6351E003826F, 0x142929670A0E6E70,
        0x27B70A8546D22FFC, 0x2E1B21385C26C926, 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF,
        0x650A73548BAF63DE, 0x766A0ABB3C77B2A8, 0x81C2C92E47EDAEE6, 0x92722C851482353B,
        0xA2BFE8A14CF10364, 0xA81A664BBC423001, 0xC24B8B70D0F89791, 0xC76C51A30654BE30,
        0xD192E819D6EF5218, 0xD69906245565A910, 0xF40E35855771202A, 0x106AA07032BBD1B8,
        0x19A4C116B8D2D0C8, 0x1E376C085141AB53, 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8,
        0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB, 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3,
        0x748F82EE5DEFB2FC, 0x78A5636F43172F60, 0x84C87814A1F0AB72, 0x8CC702081A6439EC,
        0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9, 0xBEF9A3F7B2C67915, 0xC67178F2E372532B,
        0xCA273ECEEA26619C, 0xD186B8C721C0C207, 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178,
        0x06F067AA72176FBA, 0x0A637DC5A2C898A6, 0x113F9804BEF90DAE, 0x1B710B35131C471B,
        0x28DB77F523047D84, 0x32CAAB7B40C72493, 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C,
        0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A, 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817,
    ]

    @inline(always)
    static func rotr64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x &>> n) | (x &<< (64 &- n))
    }

    static func compressBlocks(_ state: inout InlineArray<8, UInt64>, _ blocks: borrowing Span<UInt8>) {
        #if arch(arm64)
        var sms = state.mutableSpan
        var sraw = sms.mutableBytes
        ct_sha512_compress_blocks(&sraw, blocks.bytes)
        #else
        var pos = 0
        while pos &+ 128 <= blocks.count {
            compress(&state, blocks, offset: pos)
            pos &+= 128
        }
        #endif
    }

    static func compress(_ state: inout InlineArray<8, UInt64>, _ block: borrowing Span<UInt8>, offset: Int) {
        var w = InlineArray<80, UInt64>(repeating: 0)
        let raw = block.bytes
        for i in 0..<16 {
            w[i] = UInt64(bigEndian: raw.load(fromByteOffset: offset &+ i &* 8, as: UInt64.self))
        }
        for i in 16..<80 {
            let w15 = w[i &- 15]
            let w2 = w[i &- 2]
            let s0 = rotr64(w15, 1) ^ rotr64(w15, 8) ^ (w15 &>> 7)
            let s1 = rotr64(w2, 19) ^ rotr64(w2, 61) ^ (w2 &>> 6)
            w[i] = w[i &- 16] &+ s0 &+ w[i &- 7] &+ s1
        }

        var a = state[0], b = state[1], c = state[2], d = state[3]
        var e = state[4], f = state[5], g = state[6], h = state[7]
        let ks = Self.k

        for i in 0..<80 {
            let s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)
            let ch = (e & f) ^ (~e & g)
            let t1 = h &+ s1 &+ ch &+ ks[i] &+ w[i]
            let s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = s0 &+ maj

            h = g; g = f; f = e; e = d &+ t1
            d = c; c = b; b = a; a = t1 &+ t2
        }

        state[0] &+= a; state[1] &+= b; state[2] &+= c; state[3] &+= d
        state[4] &+= e; state[5] &+= f; state[6] &+= g; state[7] &+= h
    }
}

/// A 384-bit SHA-384 digest stored inline in `InlineArray<48, UInt8>`.
public struct SHA384Digest: Digest {
    public static let byteCount = 48
    public var bytes: InlineArray<48, UInt8>

    public init(_ bytes: InlineArray<48, UInt8>) { self.bytes = bytes }

    public var span: Span<UInt8> {
        @_lifetime(borrow self)
        get { bytes.span }
    }

    public func copyBytes(into out: inout [UInt8]) {
        for i in 0..<48 { out.append(bytes[i]) }
    }

    public func withSpan<R>(_ body: (borrowing Span<UInt8>) -> R) -> R {
        body(bytes.span)
    }

    public static func == (lhs: Self, rhs: Self) -> Bool {
        constantTimeEqual(lhs.bytes.span, rhs.bytes.span)
    }
}

/// Streaming FIPS 180-4 SHA-384 implementation.
public struct SHA384: HashFunction {
    public typealias DigestType = SHA384Digest
    public static let blockByteCount = 128
    public static let outputByteCount = 48

    private var state: InlineArray<8, UInt64> = [
        0xCBBB9D5DC1059ED8, 0x629A292A367CD507, 0x9159015A3070DD17, 0x152FECD8F70E5939,
        0x67332667FFC00B31, 0x8EB44A8768581511, 0xDB0C2E0D64F98FA7, 0x47B5481DBEFA4FA4,
    ]
    private var buffer = InlineArray<128, UInt8>(repeating: 0)
    private var bufferLen: Int = 0
    private var totalBytesLo: UInt64 = 0
    private var totalBytesHi: UInt64 = 0

    public init() {}

    public mutating func update(data: borrowing Span<UInt8>) {
        var pos = 0
        let (newLo, overflow) = totalBytesLo.addingReportingOverflow(UInt64(data.count))
        totalBytesLo = newLo
        if overflow { totalBytesHi &+= 1 }

        if bufferLen > 0 {
            let take = min(128 &- bufferLen, data.count)
            for i in 0..<take { buffer[bufferLen &+ i] = data[i] }
            bufferLen &+= take
            pos &+= take
            if bufferLen == 128 {
                let b = buffer
                SHA512Core.compressBlocks(&state, b.span)
                bufferLen = 0
            }
        }
        let bulkBlocks = (data.count &- pos) & ~127
        if bulkBlocks > 0 {
            SHA512Core.compressBlocks(&state, data.extracting(pos..<(pos &+ bulkBlocks)))
            pos &+= bulkBlocks
        }
        if pos < data.count {
            let rem = data.count &- pos
            for i in 0..<rem { buffer[i] = data[pos &+ i] }
            bufferLen = rem
        }
    }

    public func snapshot() -> SHA384Digest {
        let copy = self
        return copy.finalize()
    }

    public consuming func finalize() -> SHA384Digest {
        var s = self
        let bitsLo = s.totalBytesLo &<< 3
        let bitsHi = (s.totalBytesHi &<< 3) | (s.totalBytesLo &>> 61)
        s.buffer[s.bufferLen] = 0x80
        s.bufferLen &+= 1
        if s.bufferLen > 112 {
            for i in s.bufferLen..<128 { s.buffer[i] = 0 }
            let b = s.buffer
            SHA512Core.compressBlocks(&s.state, b.span)
            s.bufferLen = 0
        }
        for i in s.bufferLen..<112 { s.buffer[i] = 0 }
        for i in 0..<8 {
            s.buffer[112 &+ i] = UInt8(truncatingIfNeeded: bitsHi &>> UInt64(56 &- i &* 8))
            s.buffer[120 &+ i] = UInt8(truncatingIfNeeded: bitsLo &>> UInt64(56 &- i &* 8))
        }
        let last = s.buffer
        SHA512Core.compressBlocks(&s.state, last.span)

        var out = InlineArray<48, UInt8>(repeating: 0)
        for i in 0..<6 {
            let v = s.state[i]
            for j in 0..<8 {
                out[i &* 8 &+ j] = UInt8(truncatingIfNeeded: v &>> UInt64(56 &- j &* 8))
            }
        }
        return SHA384Digest(out)
    }
}

/// A 512-bit SHA-512 digest stored inline in `InlineArray<64, UInt8>` (used by Ed25519 and RSA-SHA512).
public struct SHA512Digest: Digest {
    public static let byteCount = 64
    public var bytes: InlineArray<64, UInt8>

    public init(_ bytes: InlineArray<64, UInt8>) { self.bytes = bytes }

    public var span: Span<UInt8> {
        @_lifetime(borrow self)
        get { bytes.span }
    }

    public func copyBytes(into out: inout [UInt8]) {
        for i in 0..<64 { out.append(bytes[i]) }
    }

    public func withSpan<R>(_ body: (borrowing Span<UInt8>) -> R) -> R {
        body(bytes.span)
    }

    public static func == (lhs: Self, rhs: Self) -> Bool {
        constantTimeEqual(lhs.bytes.span, rhs.bytes.span)
    }
}

/// Streaming FIPS 180-4 SHA-512 implementation.
public struct SHA512: HashFunction {
    public typealias DigestType = SHA512Digest
    public static let blockByteCount = 128
    public static let outputByteCount = 64

    private var state: InlineArray<8, UInt64> = [
        0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
        0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
    ]
    private var buffer = InlineArray<128, UInt8>(repeating: 0)
    private var bufferLen: Int = 0
    private var totalBytesLo: UInt64 = 0
    private var totalBytesHi: UInt64 = 0

    public init() {}

    public mutating func update(data: borrowing Span<UInt8>) {
        var pos = 0
        let (newLo, overflow) = totalBytesLo.addingReportingOverflow(UInt64(data.count))
        totalBytesLo = newLo
        if overflow { totalBytesHi &+= 1 }

        if bufferLen > 0 {
            let take = min(128 &- bufferLen, data.count)
            for i in 0..<take { buffer[bufferLen &+ i] = data[i] }
            bufferLen &+= take
            pos &+= take
            if bufferLen == 128 {
                let b = buffer
                SHA512Core.compressBlocks(&state, b.span)
                bufferLen = 0
            }
        }
        let bulkBlocks = (data.count &- pos) & ~127
        if bulkBlocks > 0 {
            SHA512Core.compressBlocks(&state, data.extracting(pos..<(pos &+ bulkBlocks)))
            pos &+= bulkBlocks
        }
        if pos < data.count {
            let rem = data.count &- pos
            for i in 0..<rem { buffer[i] = data[pos &+ i] }
            bufferLen = rem
        }
    }

    public consuming func finalize() -> SHA512Digest {
        var s = self
        let bitsLo = s.totalBytesLo &<< 3
        let bitsHi = (s.totalBytesHi &<< 3) | (s.totalBytesLo &>> 61)
        s.buffer[s.bufferLen] = 0x80
        s.bufferLen &+= 1
        if s.bufferLen > 112 {
            for i in s.bufferLen..<128 { s.buffer[i] = 0 }
            let b = s.buffer
            SHA512Core.compressBlocks(&s.state, b.span)
            s.bufferLen = 0
        }
        for i in s.bufferLen..<112 { s.buffer[i] = 0 }
        for i in 0..<8 {
            s.buffer[112 &+ i] = UInt8(truncatingIfNeeded: bitsHi &>> UInt64(56 &- i &* 8))
            s.buffer[120 &+ i] = UInt8(truncatingIfNeeded: bitsLo &>> UInt64(56 &- i &* 8))
        }
        let last = s.buffer
        SHA512Core.compressBlocks(&s.state, last.span)

        var out = InlineArray<64, UInt8>(repeating: 0)
        for i in 0..<8 {
            let v = s.state[i]
            for j in 0..<8 {
                out[i &* 8 &+ j] = UInt8(truncatingIfNeeded: v &>> UInt64(56 &- j &* 8))
            }
        }
        return SHA512Digest(out)
    }
}

// MARK: - Legacy / Protocol Compatibility Hashes (Insecure)

/// Cryptographic algorithms that are no longer collision-resistant and must only be used
/// for backwards compatibility with legacy wire protocols (such as RFC 6455 WebSocket
/// `Sec-WebSocket-Accept` handshakes).
public enum Insecure {
    /// A 160-bit SHA-1 digest stored inline in `InlineArray<20, UInt8>`.
    public struct SHA1Digest: Digest {
        public static let byteCount = 20
        public var bytes: InlineArray<20, UInt8>

        public init(_ bytes: InlineArray<20, UInt8>) { self.bytes = bytes }

        public var span: Span<UInt8> {
            @_lifetime(borrow self)
            get { bytes.span }
        }

        public func copyBytes(into out: inout [UInt8]) {
            for i in 0..<20 { out.append(bytes[i]) }
        }

        public func withSpan<R>(_ body: (borrowing Span<UInt8>) -> R) -> R {
            body(bytes.span)
        }

        public static func == (lhs: Self, rhs: Self) -> Bool {
            constantTimeEqual(lhs.bytes.span, rhs.bytes.span)
        }
    }

    /// Streaming FIPS 180-4 / RFC 3174 SHA-1 hash function using stack-allocated `InlineArray` buffers.
    ///
    /// > Warning: SHA-1 is cryptographically broken against collision attacks. Use ``SHA256``,
    /// > ``SHA384``, or ``SHA512`` for security-sensitive hashing; use `Insecure.SHA1` solely when
    /// > mandated by an external protocol specification (e.g., RFC 6455 WebSocket handshakes).
    public struct SHA1: HashFunction {
        public typealias DigestType = SHA1Digest
        public static let blockByteCount = 64
        public static let outputByteCount = 20

        private var state: InlineArray<5, UInt32> = [
            0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0,
        ]
        private var buffer = InlineArray<64, UInt8>(repeating: 0)
        private var bufferLen: Int = 0
        private var totalBytes: UInt64 = 0

        public init() {}

        @inline(always)
        private static func rotl32(_ x: UInt32, _ n: UInt32) -> UInt32 {
            (x &<< n) | (x &>> (32 &- n))
        }

        private mutating func compress(_ block: borrowing Span<UInt8>, offset: Int) {
            var w = InlineArray<80, UInt32>(repeating: 0)
            let raw = block.bytes
            for i in 0..<16 {
                w[i] = UInt32(bigEndian: raw.load(fromByteOffset: offset &+ i &* 4, as: UInt32.self))
            }
            for i in 16..<80 {
                w[i] = Self.rotl32(w[i &- 3] ^ w[i &- 8] ^ w[i &- 14] ^ w[i &- 16], 1)
            }

            var a = state[0], b = state[1], c = state[2], d = state[3], e = state[4]
            for i in 0..<80 {
                let f: UInt32
                let k: UInt32
                if i < 20 {
                    f = (b & c) | (~b & d)
                    k = 0x5A827999
                } else if i < 40 {
                    f = b ^ c ^ d
                    k = 0x6ED9EBA1
                } else if i < 60 {
                    f = (b & c) | (b & d) | (c & d)
                    k = 0x8F1BBCDC
                } else {
                    f = b ^ c ^ d
                    k = 0xCA62C1D6
                }
                let temp = Self.rotl32(a, 5) &+ f &+ e &+ k &+ w[i]
                e = d
                d = c
                c = Self.rotl32(b, 30)
                b = a
                a = temp
            }

            state[0] &+= a
            state[1] &+= b
            state[2] &+= c
            state[3] &+= d
            state[4] &+= e
        }

        public mutating func update(data: borrowing Span<UInt8>) {
            var pos = 0
            totalBytes &+= UInt64(data.count)
            if bufferLen > 0 {
                let take = min(64 &- bufferLen, data.count)
                for i in 0..<take { buffer[bufferLen &+ i] = data[i] }
                bufferLen &+= take
                pos &+= take
                if bufferLen == 64 {
                    let b = buffer
                    compress(b.span, offset: 0)
                    bufferLen = 0
                }
            }
            while pos &+ 64 <= data.count {
                compress(data, offset: pos)
                pos &+= 64
            }
            if pos < data.count {
                let rem = data.count &- pos
                for i in 0..<rem { buffer[i] = data[pos &+ i] }
                bufferLen = rem
            }
        }

        public consuming func finalize() -> SHA1Digest {
            var s = self
            let bitLen = s.totalBytes &* 8
            s.buffer[s.bufferLen] = 0x80
            s.bufferLen &+= 1
            if s.bufferLen > 56 {
                for i in s.bufferLen..<64 { s.buffer[i] = 0 }
                let b = s.buffer
                s.compress(b.span, offset: 0)
                s.bufferLen = 0
            }
            for i in s.bufferLen..<56 { s.buffer[i] = 0 }
            for i in 0..<8 {
                s.buffer[56 &+ i] = UInt8(truncatingIfNeeded: bitLen &>> UInt64(56 &- i &* 8))
            }
            let last = s.buffer
            s.compress(last.span, offset: 0)

            var out = InlineArray<20, UInt8>(repeating: 0)
            for i in 0..<5 {
                let v = s.state[i]
                out[i &* 4] = UInt8(truncatingIfNeeded: v &>> 24)
                out[i &* 4 &+ 1] = UInt8(truncatingIfNeeded: v &>> 16)
                out[i &* 4 &+ 2] = UInt8(truncatingIfNeeded: v &>> 8)
                out[i &* 4 &+ 3] = UInt8(truncatingIfNeeded: v)
            }
            return SHA1Digest(out)
        }
    }
}

// MARK: - RFC 2104 HMAC<H: HashFunction>

/// Generic RFC 2104 Keyed-Hash Message Authentication Code parameterized over any ``HashFunction``.
public struct HMAC<H: HashFunction>: Sendable {
    private var inner: H
    private var outerPad: InlineArray<128, UInt8>

    /// Initializes streaming HMAC using a borrowed key span.
    public init(key: borrowing Span<UInt8>) {
        let blockSize = H.blockByteCount
        var keyBlock = InlineArray<128, UInt8>(repeating: 0)
        if key.count > blockSize {
            let hashed = H.hash(data: key)
            hashed.withSpan { hs in
                for i in 0..<hs.count { keyBlock[i] = hs[i] }
            }
        } else {
            for i in 0..<key.count { keyBlock[i] = key[i] }
        }

        var innerPad = InlineArray<128, UInt8>(repeating: 0)
        var outer = InlineArray<128, UInt8>(repeating: 0)
        for i in 0..<blockSize {
            innerPad[i] = keyBlock[i] ^ 0x36
            outer[i] = keyBlock[i] ^ 0x5C
        }
        self.inner = H()
        self.inner.update(data: innerPad.span.extracting(first: blockSize))
        self.outerPad = outer
        var kms = keyBlock.mutableSpan; secureZero(&kms)
        var ims = innerPad.mutableSpan; secureZero(&ims)
    }

    /// Feeds additional message bytes into the HMAC state.
    public mutating func update(data: borrowing Span<UInt8>) {
        inner.update(data: data)
    }

    /// Finalizes and returns the authentication digest.
    public consuming func finalize() -> H.DigestType {
        var s = self
        let innerDigest = s.inner.finalize()
        var outer = H()
        outer.update(data: s.outerPad.span.extracting(first: H.blockByteCount))
        innerDigest.withSpan { outer.update(data: $0) }
        var oms = s.outerPad.mutableSpan; secureZero(&oms)
        return outer.finalize()
    }

    /// Computes a one-shot HMAC tag.
    public static func authenticationCode(for data: borrowing Span<UInt8>, using key: borrowing Span<UInt8>) -> H.DigestType {
        var mac = Self(key: key)
        mac.update(data: data)
        return mac.finalize()
    }

    /// Constant-time verification of `code` against the computed HMAC of `data`.
    public static func isValidAuthenticationCode(
        _ code: borrowing Span<UInt8>,
        authenticating data: borrowing Span<UInt8>,
        using key: borrowing Span<UInt8>
    ) -> Bool {
        let expected = authenticationCode(for: data, using: key)
        return expected.withSpan { constantTimeEqual($0, code) }
    }
}

// MARK: - RFC 5869 HKDF + RFC 8446 §7.1 TLS 1.3 Key Derivation

/// Generic RFC 5869 HKDF and RFC 8446 §7.1 `HKDF-Expand-Label` parameterized over any ``HashFunction``.
public enum HKDF<H: HashFunction> {
    /// `HKDF-Extract(salt, ikm) -> PRK`.
    public static func extract(
        inputKeyMaterial ikm: borrowing Span<UInt8>,
        salt: borrowing Span<UInt8>
    ) -> H.DigestType {
        if salt.count == 0 {
            let zeros = InlineArray<64, UInt8>(repeating: 0)
            return HMAC<H>.authenticationCode(for: ikm, using: zeros.span.extracting(first: H.outputByteCount))
        }
        return HMAC<H>.authenticationCode(for: ikm, using: salt)
    }

    /// `HKDF-Expand(prk, info, L)` writing directly into a caller-provided `MutableSpan<UInt8>`.
    public static func expand(
        pseudoRandomKey prk: borrowing Span<UInt8>,
        info: borrowing Span<UInt8>,
        into output: inout MutableSpan<UInt8>
    ) {
        let hashLen = H.outputByteCount
        var prev = InlineArray<64, UInt8>(repeating: 0)
        var prevLen = 0
        var written = 0
        var counter: UInt8 = 1

        while written < output.count {
            var mac = HMAC<H>(key: prk)
            if prevLen > 0 {
                mac.update(data: prev.span.extracting(first: prevLen))
            }
            mac.update(data: info)
            let c = InlineArray<1, UInt8>(repeating: counter)
            mac.update(data: c.span)
            let block = mac.finalize()
            block.withSpan { bs in
                let take = min(hashLen, output.count &- written)
                for i in 0..<take { output[written &+ i] = bs[i] }
                for i in 0..<hashLen { prev[i] = bs[i] }
            }
            prevLen = hashLen
            written &+= min(hashLen, output.count &- written)
            counter &+= 1
        }
        var pms = prev.mutableSpan; secureZero(&pms)
    }

    /// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)` with zero heap allocation.
    ///
    /// Automatically prepends `"tls13 "` to `label`.
    public static func expandLabel(
        secret: borrowing Span<UInt8>,
        label: String,
        context: borrowing Span<UInt8>,
        into output: inout MutableSpan<UInt8>
    ) {
        let prefix = "tls13 ".utf8Span.span
        let labelBytes = label.utf8Span.span
        let fullLabelLen = prefix.count &+ labelBytes.count
        let infoLen = 2 &+ 1 &+ fullLabelLen &+ 1 &+ context.count

        var info = InlineArray<256, UInt8>(repeating: 0)
        info[0] = UInt8((output.count >> 8) & 0xFF)
        info[1] = UInt8(output.count & 0xFF)
        info[2] = UInt8(fullLabelLen & 0xFF)
        var pos = 3
        for i in 0..<prefix.count { info[pos] = prefix[i]; pos &+= 1 }
        for i in 0..<labelBytes.count { info[pos] = labelBytes[i]; pos &+= 1 }
        info[pos] = UInt8(context.count & 0xFF); pos &+= 1
        for i in 0..<context.count { info[pos] = context[i]; pos &+= 1 }

        expand(pseudoRandomKey: secret, info: info.span.extracting(first: infoLen), into: &output)
    }
}
