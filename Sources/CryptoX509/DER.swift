// DER.swift — Strict zero-copy ASN.1 DER parser and X.509 UTC/GeneralizedTime decoder.
// Pure Embedded Swift, ~Escapable spans, zero Foundation, zero unsafe.

// MARK: - Strict ASN.1 DER Tag-Length-Value Primitives

/// A single ASN.1 DER Tag-Length-Value slice over a borrowed `Span<UInt8>`.
public struct DERElement: ~Escapable {
    public let tag: UInt8
    public let fullRange: Range<Int>
    public let value: Span<UInt8>

    @_lifetime(copy value)
    public init(tag: UInt8, fullRange: Range<Int>, value: Span<UInt8>) {
        self.tag = tag
        self.fullRange = fullRange
        self.value = value
    }
}

/// Parses a strict canonical DER length starting at `pos`.
/// Rejects indefinite lengths (`0x80`), lengths > 4 bytes, and non-minimal long-form encodings.
public func parseStrictDERLength(_ bytes: borrowing Span<UInt8>, at pos: Int) -> (length: Int, nextOffset: Int)? {
    guard pos < bytes.count else { return nil }
    let first = bytes[pos]
    if first < 0x80 {
        return (Int(first), pos &+ 1)
    }
    let count = Int(first & 0x7F)
    guard count > 0, count <= 4, pos &+ 1 &+ count <= bytes.count else { return nil }
    // Strict DER: leading length octet must not be 0x00
    guard bytes[pos &+ 1] != 0 else { return nil }
    var len = 0
    for i in 0..<count {
        len = (len &<< 8) | Int(bytes[pos &+ 1 &+ i])
    }
    // Strict DER: long form must only be used for lengths >= 128
    guard len >= 0x80 else { return nil }
    return (len, pos &+ 1 &+ count)
}

/// Non-escapable streaming ASN.1 DER cursor enforcing canonical DER length rules.
public struct DERReader: ~Escapable {
    public let bytes: Span<UInt8>
    public var position: Int

    @_lifetime(copy bytes)
    public init(_ bytes: Span<UInt8>, position: Int = 0) {
        self.bytes = bytes
        self.position = position
    }

    public var isAtEnd: Bool { position >= bytes.count }

    @_lifetime(copy self)
    public mutating func next() -> DERElement? {
        guard position < bytes.count else { return nil }
        let start = position
        let tag = bytes[position]
        guard let (len, valStart) = parseStrictDERLength(bytes, at: position &+ 1),
              valStart &+ len <= bytes.count
        else { return nil }
        position = valStart &+ len
        return DERElement(tag: tag, fullRange: start..<position, value: bytes.extracting(valStart..<position))
    }
}

// MARK: - X.509 ASN.1 Time Decoder (UTCTime & GeneralizedTime -> UNIX Epoch Seconds)

enum DERTime {
    /// Parses an ASN.1 `UTCTime` (tag `0x17`, `YYMMDDHHMMSSZ`) or `GeneralizedTime` (tag `0x18`, `YYYYMMDDHHMMSSZ`)
    /// into UTC UNIX epoch seconds (`Int64`), returning `nil` if malformed.
    static func parseEpochSeconds(tag: UInt8, value b: borrowing Span<UInt8>) -> Int64? {
        @inline(__always)
        func digit(_ idx: Int) -> Int? {
            let c = b[idx]
            guard c >= 0x30 && c <= 0x39 else { return nil }
            return Int(c &- 0x30)
        }
        @inline(__always)
        func two(_ idx: Int) -> Int? {
            guard let a = digit(idx), let d = digit(idx &+ 1) else { return nil }
            return a &* 10 &+ d
        }

        let year: Int
        let off: Int
        if tag == 0x17 { // UTCTime: YYMMDDHHMMSSZ (13 bytes)
            guard b.count == 13, b[12] == 0x5A, let yy = two(0) else { return nil }
            // RFC 5280 §4.1.2.5.1: 50..99 -> 1950..1999, 00..49 -> 2000..2049
            year = yy >= 50 ? (1900 &+ yy) : (2000 &+ yy)
            off = 2
        } else if tag == 0x18 { // GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes)
            guard b.count == 15, b[14] == 0x5A, let hi = two(0), let lo = two(2) else { return nil }
            year = hi &* 100 &+ lo
            off = 4
        } else {
            return nil
        }

        guard let month = two(off), month >= 1 && month <= 12,
              let day = two(off &+ 2), day >= 1 && day <= 31,
              let hour = two(off &+ 4), hour >= 0 && hour <= 23,
              let minute = two(off &+ 6), minute >= 0 && minute <= 59,
              let second = two(off &+ 8), second >= 0 && second <= 60
        else { return nil }

        // Civil date to days since 1970-01-01 (branchless Gregorian calendar formula)
        let y = Int64(month <= 2 ? year &- 1 : year)
        let era = (y >= 0 ? y : y &- 399) / 400
        let yoe = y &- era &* 400
        let m = Int64(month)
        let doy = (153 &* (m &+ (m > 2 ? -3 : 9)) &+ 2) / 5 &+ Int64(day) &- 1
        let doe = yoe &* 365 &+ yoe / 4 &- yoe / 100 &+ doy
        let days = era &* 146097 &+ doe &- 719468
        return days &* 86400 &+ Int64(hour &* 3600 &+ minute &* 60 &+ second)
    }
}
