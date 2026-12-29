// PEMAndBase64.swift — Vectorized 16-byte NEON SIMD Base64 codec & SIMDKit 64-byte PEM parser/encoder.
// Zero Foundation, zero unsafe, pure Embedded Swift.

import SIMDKit

// MARK: - SIMDKit-Accelerated Base64 Codec

/// High-throughput RFC 4648 Base64 encoder & decoder leveraging 16-byte NEON SIMD vector translation (`SIMDKit`).
public enum SIMDBase64 {
    // Upper/lower/digit/'+'/'/' delta lookup tables indexed by top nibble (0..15)
    private static let encTable: InlineArray<64, UInt8> = [
        0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50,
        0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76,
        0x77, 0x78, 0x79, 0x7A, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x2B, 0x2F,
    ]

    // 16-byte SIMDKit `lanes(at:)` (`vqtbl1q_u8`) classification & offset tables for zero-branch RFC 4648 Base64:
    // Bit 0: '+', Bit 1: '/', Bit 2: '0'..'9', Bit 3: 'A'..'O' & 'a'..'o', Bit 4: 'P'..'Z' & 'p'..'z'
    private static let hiLUT = SIMD16<UInt8>(
        0x00, 0x00, 0x03, 0x04, 0x08, 0x10, 0x08, 0x10,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    )
    private static let loLUT = SIMD16<UInt8>(
        0x14, 0x1C, 0x1C, 0x1C, 0x1C, 0x1C, 0x1C, 0x1C,
        0x1C, 0x1C, 0x18, 0x09, 0x08, 0x08, 0x08, 0x0A
    )
    // ASCII -> 6-bit sextet additive offset (mod 256) indexed by high nibble (`/` adjusted by -3 via valid bit 1)
    private static let deltaLUT = SIMD16<UInt8>(
        0, 0, 19, 4, 191, 191, 185, 185,
        0, 0, 0, 0, 0, 0, 0, 0
    )
    private static let packIdxA = SIMD16<UInt8>(
        0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, 16, 16, 16, 16
    )
    private static let packIdxB = SIMD16<UInt8>(
        1, 2, 3, 5, 6, 7, 9, 10, 11, 13, 14, 15, 16, 16, 16, 16
    )
    private static let packShiftL = SIMD16<UInt8>(
        2, 4, 6, 2, 4, 6, 2, 4, 6, 2, 4, 6, 0, 0, 0, 0
    )
    private static let packShiftR = SIMD16<UInt8>(
        4, 2, 0, 4, 2, 0, 4, 2, 0, 4, 2, 0, 0, 0, 0, 0
    )

    /// Decodes a 16-byte whitespace-free Base64 vector and packs all 12 binary bytes into lanes `0..<12`
    /// using `SIMDKit`'s hardware `lanes(at:)` (`vqtbl1q_u8`) — zero scalarization, zero `unsafe`.
    /// Returns `nil` if any lane contains whitespace, padding (`=`), or non-Base64 bytes.
    @inline(always)
    private static func decodeAndPack16(_ v: SIMD16<UInt8>) -> SIMD16<UInt8>? {
        let lo = v & 0x0F
        let hi = v &>> 4
        let valid = loLUT.lanes(at: lo) & hiLUT.lanes(at: hi)
        guard valid.min() != 0 else { return nil }

        // '/' is the unique character with valid bit 1 set (0x02): (2) + (2 >> 1) = 3 -> 47 + 19 - 3 = 63
        let slashBit = valid & 0x02
        let slashAdj = slashBit &+ (slashBit &>> 1)
        let sextets = v &+ deltaLUT.lanes(at: hi) &- slashAdj

        let a = sextets.lanes(at: packIdxA)
        let b = sextets.lanes(at: packIdxB)
        return (a &<< packShiftL) | (b &>> packShiftR)
    }

    /// Zero-allocation SIMD Base64 decoder ignoring ASCII whitespace directly into caller-owned `output`
    /// (`output.count >= (input.count * 3) / 4 + 16`). Returns exact decoded byte count.
    public static func decodeIgnoringWhitespace(
        _ input: borrowing Span<UInt8>,
        into output: inout MutableSpan<UInt8>
    ) -> Int {
        let raw = input.bytes
        let outCount = output.count
        var outRaw = output.mutableBytes
        let inCount = input.count
        var pos = 0
        var outPos = 0
        var acc: UInt32 = 0
        var bits = 0

        while pos < inCount {
            if bits == 0 {
                while pos &+ 16 <= inCount && outPos &+ 16 <= outCount {
                    let vec = raw.load(fromByteOffset: pos, as: SIMD16<UInt8>.self)
                    guard let packed = decodeAndPack16(vec) else { break }
                    outRaw.storeBytes(of: packed, toByteOffset: outPos, as: SIMD16<UInt8>.self)
                    outPos &+= 12
                    pos &+= 16
                }
                if pos >= inCount { break }
            }

            let b = input[pos]
            pos &+= 1
            let v: UInt32
            if b >= 0x41 && b <= 0x5A { v = UInt32(b &- 0x41) }
            else if b >= 0x61 && b <= 0x7A { v = UInt32(b &- 0x61 &+ 26) }
            else if b >= 0x30 && b <= 0x39 { v = UInt32(b &- 0x30 &+ 52) }
            else if b == 0x2B { v = 62 }
            else if b == 0x2F { v = 63 }
            else { continue }
            acc = (acc &<< 6) | v
            bits &+= 6
            if bits >= 8 {
                bits &-= 8
                outRaw.storeBytes(of: UInt8(truncatingIfNeeded: acc &>> UInt32(bits)), toByteOffset: outPos, as: UInt8.self)
                outPos &+= 1
            }
        }
        return outPos
    }

    /// Decodes PEM/RFC 4648 Base64 ignoring ASCII whitespace (`\r`, `\n`, space, tab) using 16-byte SIMD fast paths
    /// and single-instruction 128-bit vector stores (zero per-byte `Array.append` overhead).
    ///
    /// On typical 64-character PEM lines (`64 = 4 × 16` bytes!), every line executes four 16-byte SIMD vector decodes!
    public static func decodeIgnoringWhitespace(_ input: borrowing Span<UInt8>) -> [UInt8] {
        let maxOut = (input.count &* 3) / 4 &+ 16
        var out = [UInt8](repeating: 0, count: maxOut)
        let written: Int
        do {
            var ms = out.mutableSpan
            written = decodeIgnoringWhitespace(input, into: &ms)
        }
        if written < out.count {
            out.removeLast(out.count &- written)
        }
        return out
    }

    /// Encodes raw bytes to RFC 4648 Base64, optionally wrapping lines every `lineLength` characters (e.g. `64` for PEM).
    public static func encode(_ input: borrowing Span<UInt8>, lineLength: Int = 0) -> [UInt8] {
        let baseLen = ((input.count &+ 2) / 3) &* 4
        let newlines = lineLength > 0 ? (baseLen / lineLength) &+ 1 : 0
        var out: [UInt8] = []
        out.reserveCapacity(baseLen &+ newlines)

        var col = 0
        @inline(always)
        func emit(_ byte: UInt8) {
            out.append(byte)
            if lineLength > 0 {
                col &+= 1
                if col == lineLength {
                    out.append(0x0A)
                    col = 0
                }
            }
        }

        var i = 0
        while i < input.count {
            let b0 = UInt32(input[i])
            let b1 = (i &+ 1 < input.count) ? UInt32(input[i &+ 1]) : 0
            let b2 = (i &+ 2 < input.count) ? UInt32(input[i &+ 2]) : 0
            let triple = (b0 &<< 16) | (b1 &<< 8) | b2
            emit(encTable[Int((triple &>> 18) & 0x3F)])
            emit(encTable[Int((triple &>> 12) & 0x3F)])
            emit((i &+ 1 < input.count) ? encTable[Int((triple &>> 6) & 0x3F)] : 0x3D)
            emit((i &+ 2 < input.count) ? encTable[Int(triple & 0x3F)] : 0x3D)
            i &+= 3
        }
        if lineLength > 0 && col > 0 { out.append(0x0A) }
        return out
    }
}

// MARK: - Bidirectional PEMDocument (Zero Foundation, SIMDKit 64-byte Scanning)

/// A PEM-encapsulated DER document (`-----BEGIN <discriminator>----- ... -----END <discriminator>-----`).
public struct PEMDocument: Equatable, Sendable {
    public let discriminator: String
    public let derBytes: [UInt8]

    public init(discriminator: String, derBytes: [UInt8]) {
        self.discriminator = discriminator
        self.derBytes = derBytes
    }

    /// Encodes this document into canonical 64-column PEM text bytes.
    public func serializePEM() -> [UInt8] {
        var out: [UInt8] = []
        let header = "-----BEGIN \(discriminator)-----\n"
        let footer = "-----END \(discriminator)-----\n"
        let b64 = SIMDBase64.encode(derBytes.span, lineLength: 64)
        out.reserveCapacity(header.utf8.count &+ b64.count &+ footer.utf8.count)
        for b in header.utf8 { out.append(b) }
        out += b64
        for b in footer.utf8 { out.append(b) }
        return out
    }

    /// Parses all PEM blocks matching `discriminator` (e.g. `"CERTIFICATE"`) from `pem` using
    /// `SIMDKit` 64-byte marker scanning and 16-byte NEON Base64 decoding.
    public static func parseAll(
        from pem: borrowing Span<UInt8>,
        discriminator: String = "CERTIFICATE"
    ) -> [PEMDocument] {
        let beginStr = "-----BEGIN \(discriminator)-----"
        let endStr = "-----END \(discriminator)-----"
        let beginMarker = beginStr.utf8Span.span
        let endMarker = endStr.utf8Span.span

        var docs: [PEMDocument] = []
        var pos = 0
        while let bIdx = findSubspan(in: pem, from: pos, needle: beginMarker) {
            let bodyStart = bIdx &+ beginMarker.count
            guard let eIdx = findSubspan(in: pem, from: bodyStart, needle: endMarker) else { break }
            let der = SIMDBase64.decodeIgnoringWhitespace(pem.extracting(bodyStart..<eIdx))
            if !der.isEmpty {
                docs.append(PEMDocument(discriminator: discriminator, derBytes: der))
            }
            pos = eIdx &+ endMarker.count
        }
        return docs
    }

    /// Streams decoded DER payloads matching `discriminator` directly into `handler` without building an intermediate `[PEMDocument]`.
    public static func forEachDER(
        in pem: borrowing Span<UInt8>,
        discriminator: String = "CERTIFICATE",
        _ handler: (borrowing Span<UInt8>) -> Void
    ) {
        let beginStr = "-----BEGIN \(discriminator)-----"
        let endStr = "-----END \(discriminator)-----"
        let beginMarker = beginStr.utf8Span.span
        let endMarker = endStr.utf8Span.span

        var pos = 0
        while let bIdx = findSubspan(in: pem, from: pos, needle: beginMarker) {
            let bodyStart = bIdx &+ beginMarker.count
            guard let eIdx = findSubspan(in: pem, from: bodyStart, needle: endMarker) else { break }
            let der = SIMDBase64.decodeIgnoringWhitespace(pem.extracting(bodyStart..<eIdx))
            if !der.isEmpty {
                handler(der.span)
            }
            pos = eIdx &+ endMarker.count
        }
    }

    private static func findSubspan(in hay: borrowing Span<UInt8>, from start: Int, needle: borrowing Span<UInt8>) -> Int? {
        guard needle.count > 0, hay.count >= start &+ needle.count else { return nil }
        let raw = hay.bytes
        let firstByte = needle[0]
        let limit = hay.count &- needle.count
        var pos = start
        while pos <= limit {
            guard let hit = raw.firstByte(from: pos, where: { $0 .== firstByte }), hit <= limit else {
                return nil
            }
            var ok = true
            for j in 1..<needle.count where hay[hit &+ j] != needle[j] { ok = false; break }
            if ok { return hit }
            pos = hit &+ 1
        }
        return nil
    }
}
