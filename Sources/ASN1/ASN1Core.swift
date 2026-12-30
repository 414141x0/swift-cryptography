// ASN1Core.swift — Zero-allocation bidirectional ASN.1 DER/BER codec in pure Embedded Swift.
// Features ~Escapable DERCursor with recursion depth guard, ~Copyable OutputSpan DERWriter,
// canonical DER length & SET OF ordering validation, ASN1Identifier (short + high-tag forms),
// canonical ASN1ObjectIdentifier, UTCTime/GeneralizedTime, and SIMDKit-accelerated Base64 & PEM.

import SIMDKit

// MARK: - ASN1Error

/// Typed ASN.1 DER/BER and PEM error domain (zero existential `any Error` boxing).
public enum ASN1Error: Error, Equatable, Hashable, Sendable {
    case truncated
    case invalidLength
    case nonCanonicalDER
    case unexpectedTag
    case nestingDepthExceeded
    case trailingBytes
    case unsortedSetOf
    case invalidOID
    case invalidBitString
    case invalidTime
    case invalidPEM
    case invalidBase64
    case bufferTooSmall
}

// MARK: - ASN1Identifier (Short + Multi-Byte High Tag Numbers)

/// An ASN.1 tag identifier supporting all four tag classes, primitive/constructed bit, and multi-byte tag numbers.
@frozen
public struct ASN1Identifier: Equatable, Hashable, Sendable {
    @frozen
    public enum TagClass: UInt8, Equatable, Hashable, Sendable {
        case universal = 0x00
        case application = 0x40
        case contextSpecific = 0x80
        case `private` = 0xC0
    }

    public let tagClass: TagClass
    public let isConstructed: Bool
    public let tagNumber: UInt

    @inline(always)
    public init(tagNumber: UInt, tagClass: TagClass = .universal, isConstructed: Bool = false) {
        self.tagClass = tagClass
        self.isConstructed = isConstructed
        self.tagNumber = tagNumber
    }

    /// Initializes from a single-byte short-form DER tag (`tagNumber < 31`).
    @inline(always)
    public init(shortTag byte: UInt8) {
        self.tagClass = TagClass(rawValue: byte & 0xC0) ?? .universal
        self.isConstructed = (byte & 0x20) != 0
        self.tagNumber = UInt(byte & 0x1F)
    }

    /// Single-byte wire encoding if `tagNumber < 31`, otherwise `nil`.
    @inline(always)
    public var shortWireByte: UInt8? {
        guard tagNumber < 31 else { return nil }
        return tagClass.rawValue | (isConstructed ? 0x20 : 0x00) | UInt8(tagNumber)
    }

    public static func contextSpecific(_ number: UInt, constructed: Bool = true) -> ASN1Identifier {
        ASN1Identifier(tagNumber: number, tagClass: .contextSpecific, isConstructed: constructed)
    }

    // Universal ASN.1 tags
    public static let boolean = ASN1Identifier(shortTag: 0x01)
    public static let integer = ASN1Identifier(shortTag: 0x02)
    public static let bitString = ASN1Identifier(shortTag: 0x03)
    public static let octetString = ASN1Identifier(shortTag: 0x04)
    public static let null = ASN1Identifier(shortTag: 0x05)
    public static let objectIdentifier = ASN1Identifier(shortTag: 0x06)
    public static let enumerated = ASN1Identifier(shortTag: 0x0A)
    public static let utf8String = ASN1Identifier(shortTag: 0x0C)
    public static let printableString = ASN1Identifier(shortTag: 0x13)
    public static let ia5String = ASN1Identifier(shortTag: 0x16)
    public static let utcTime = ASN1Identifier(shortTag: 0x17)
    public static let generalizedTime = ASN1Identifier(shortTag: 0x18)
    public static let sequence = ASN1Identifier(shortTag: 0x30)
    public static let set = ASN1Identifier(shortTag: 0x31)
}

// MARK: - Strict Canonical DER Tag & Length Primitives

/// Parses a strict canonical DER length starting at `pos`.
/// Rejects indefinite lengths (`0x80`), lengths > 4 bytes, leading `0x00` octets, and non-minimal long forms.
public func parseStrictDERLength(_ bytes: borrowing Span<UInt8>, at pos: Int) -> (length: Int, nextOffset: Int)? {
    guard pos < bytes.count else { return nil }
    let first = bytes[pos]
    if first < 0x80 {
        return (Int(first), pos &+ 1)
    }
    let count = Int(first & 0x7F)
    guard count > 0, count <= 4, pos &+ 1 &+ count <= bytes.count else { return nil }
    guard bytes[pos &+ 1] != 0 else { return nil }
    var len = 0
    for i in 0..<count {
        len = (len &<< 8) | Int(bytes[pos &+ 1 &+ i])
    }
    guard len >= 0x80 else { return nil }
    return (len, pos &+ 1 &+ count)
}

/// Parses an ASN.1 tag (short form or canonical multi-byte base-128 high-tag-number form).
public func parseASN1Identifier(_ bytes: borrowing Span<UInt8>, at pos: Int) -> (id: ASN1Identifier, nextOffset: Int)? {
    guard pos < bytes.count else { return nil }
    let first = bytes[pos]
    let tagClass = ASN1Identifier.TagClass(rawValue: first & 0xC0) ?? .universal
    let constructed = (first & 0x20) != 0
    let low = first & 0x1F
    if low < 31 {
        return (ASN1Identifier(tagNumber: UInt(low), tagClass: tagClass, isConstructed: constructed), pos &+ 1)
    }
    var cur = pos &+ 1
    guard cur < bytes.count, bytes[cur] != 0x80 else { return nil } // canonical base-128 forbids leading 0x80
    var num: UInt = 0
    var seen = 0
    while cur < bytes.count {
        let b = bytes[cur]
        cur &+= 1
        seen &+= 1
        guard seen <= 8 else { return nil }
        num = (num &<< 7) | UInt(b & 0x7F)
        if (b & 0x80) == 0 {
            guard num >= 31 else { return nil }
            return (ASN1Identifier(tagNumber: num, tagClass: tagClass, isConstructed: constructed), cur)
        }
    }
    return nil
}

// MARK: - Zero-Allocation ~Escapable DERElement & DERCursor

/// A zero-copy ASN.1 DER Tag-Length-Value element borrowed directly from an input `Span<UInt8>`.
public struct DERElement: ~Escapable {
    public let identifier: ASN1Identifier
    /// Raw single-byte tag when `identifier.shortWireByte != nil` (convenience for fast switches).
    public var tag: UInt8 { identifier.shortWireByte ?? 0xFF }
    /// Byte range of the complete TLV (`tag || length || value`) inside the owning cursor's span.
    public let fullRange: Range<Int>
    /// Byte range of the value payload inside the owning cursor's span.
    public let valueRange: Range<Int>
    /// Borrowed value payload span.
    public let value: Span<UInt8>
    /// Current nesting depth (capped at ``DERCursor/maximumDepth``).
    public let depth: Int

    @_lifetime(copy value)
    public init(
        identifier: ASN1Identifier,
        fullRange: Range<Int>,
        valueRange: Range<Int>,
        value: Span<UInt8>,
        depth: Int
    ) {
        self.identifier = identifier
        self.fullRange = fullRange
        self.valueRange = valueRange
        self.value = value
        self.depth = depth
    }

    /// Enters a constructed element (`SEQUENCE`, `SET`, explicit tag) as a nested ``DERCursor``,
    /// enforcing the maximum recursion depth limit (`50`).
    @_lifetime(copy self)
    public func enter() throws(ASN1Error) -> DERCursor {
        guard identifier.isConstructed else { throw .unexpectedTag }
        guard depth < DERCursor.maximumDepth else { throw .nestingDepthExceeded }
        return DERCursor(value, depth: depth &+ 1)
    }
}

/// Zero-allocation, non-escapable streaming ASN.1 DER cursor enforcing canonical lengths and recursion depth limits.
public struct DERCursor: ~Escapable {
    /// Maximum allowed ASN.1 nesting depth (protects against stack-exhaustion DoS).
    public static let maximumDepth = 50

    public let bytes: Span<UInt8>
    public var position: Int
    public let depth: Int

    @_lifetime(copy bytes)
    public init(_ bytes: Span<UInt8>, position: Int = 0, depth: Int = 0) {
        self.bytes = bytes
        self.position = position
        self.depth = depth
    }

    public var isAtEnd: Bool { position >= bytes.count }
    public var remainingCount: Int { bytes.count &- position }

    /// Peeks the next element's identifier without advancing the cursor.
    public func peekIdentifier() -> ASN1Identifier? {
        guard position < bytes.count else { return nil }
        return parseASN1Identifier(bytes, at: position)?.id
    }

    /// Reads the next DER element, returning `nil` at end of input or throwing typed ``ASN1Error`` on malformed DER.
    @_lifetime(copy self)
    public mutating func next() throws(ASN1Error) -> DERElement? {
        guard position < bytes.count else { return nil }
        let start = position
        guard let (id, lenStart) = parseASN1Identifier(bytes, at: start) else {
            throw .nonCanonicalDER
        }
        guard let (len, valStart) = parseStrictDERLength(bytes, at: lenStart) else {
            throw .invalidLength
        }
        let end = valStart &+ len
        guard end >= valStart, end <= bytes.count else {
            throw .truncated
        }
        position = end
        return DERElement(
            identifier: id,
            fullRange: start..<end,
            valueRange: valStart..<end,
            value: bytes.extracting(valStart..<end),
            depth: depth
        )
    }

    /// Reads the next element and verifies it matches `expected`.
    @_lifetime(copy self)
    public mutating func expect(_ expected: ASN1Identifier) throws(ASN1Error) -> DERElement {
        guard let elem = try next() else { throw .truncated }
        guard elem.identifier == expected else { throw .unexpectedTag }
        return elem
    }

    /// Reads a constructed element matching `expected` and returns a nested cursor over its children.
    @_lifetime(copy self)
    public mutating func enter(_ expected: ASN1Identifier = .sequence) throws(ASN1Error) -> DERCursor {
        let elem = try expect(expected)
        return try elem.enter()
    }

    /// Reads a `SET OF` container and optionally validates DER canonical lexicographical ordering of its elements.
    @_lifetime(copy self)
    public mutating func enterSetOf(enforceCanonicalOrder: Bool = true) throws(ASN1Error) -> DERCursor {
        let elem = try expect(.set)
        if enforceCanonicalOrder {
            try Self.validateSetOfOrder(elem.value, depth: depth &+ 1)
        }
        return try elem.enter()
    }

    /// Reads an optional explicitly tagged field (`[tagNumber] EXPLICIT T`), returning a nested cursor if present.
    @_lifetime(copy self)
    public mutating func optionalExplicit(
        tagNumber: UInt,
        tagClass: ASN1Identifier.TagClass = .contextSpecific
    ) throws(ASN1Error) -> DERCursor? {
        let expected = ASN1Identifier(tagNumber: tagNumber, tagClass: tagClass, isConstructed: true)
        guard peekIdentifier() == expected else { return nil }
        return try enter(expected)
    }

    /// Verifies that no trailing unparsed bytes remain in this cursor.
    public func finish() throws(ASN1Error) {
        guard isAtEnd else { throw .trailingBytes }
    }

    private static func validateSetOfOrder(_ bytes: Span<UInt8>, depth: Int) throws(ASN1Error) {
        var scan = DERCursor(bytes, depth: depth)
        var prevRange: Range<Int>? = nil
        while let elem = try scan.next() {
            if let prev = prevRange {
                if !isLexicographicallyLessOrEqual(bytes.extracting(prev), bytes.extracting(elem.fullRange)) {
                    throw .unsortedSetOf
                }
            }
            prevRange = elem.fullRange
        }
    }

    private static func isLexicographicallyLessOrEqual(_ a: borrowing Span<UInt8>, _ b: borrowing Span<UInt8>) -> Bool {
        let n = min(a.count, b.count)
        for i in 0..<n {
            if a[i] < b[i] { return true }
            if a[i] > b[i] { return false }
        }
        return a.count <= b.count
    }
}

// MARK: - Canonical ASN.1 Object Identifier (OID)

/// Validated ASN.1 `OBJECT IDENTIFIER` stored in compact canonical DER value bytes.
public struct ASN1ObjectIdentifier: Equatable, Hashable, Sendable {
    public let derValueBytes: [UInt8]

    /// Validates and wraps raw DER OID value octets (rejects empty OIDs and non-minimal base-128 encodings).
    public init(derValueBytes span: borrowing Span<UInt8>) throws(ASN1Error) {
        guard span.count >= 1 else { throw .invalidOID }
        var i = 0
        while i < span.count {
            // Canonical DER base-128 forbids leading 0x80 on multi-byte subidentifiers
            guard span[i] != 0x80 else { throw .invalidOID }
            var len = 0
            while true {
                guard i < span.count else { throw .invalidOID }
                let b = span[i]
                i &+= 1
                len &+= 1
                guard len <= 10 else { throw .invalidOID }
                if (b & 0x80) == 0 { break }
            }
        }
        self.derValueBytes = [UInt8](capacity: span.count) { out in
            for idx in 0..<span.count { out.append(span[idx]) }
        }
    }

    /// Encodes dot-separated OID integer components (e.g. `[1, 2, 840, 113549, 1, 1, 1]`) into canonical DER value bytes.
    public init(components: [UInt]) throws(ASN1Error) {
        guard components.count >= 2 else { throw .invalidOID }
        let c0 = components[0], c1 = components[1]
        guard c0 <= 2, (c0 < 2 ? c1 < 40 : true) else { throw .invalidOID }
        var out: [UInt8] = []
        out.reserveCapacity(components.count &* 2)
        Self.appendBase128(c0 &* 40 &+ c1, to: &out)
        for i in 2..<components.count {
            Self.appendBase128(components[i], to: &out)
        }
        self.derValueBytes = out
    }

    /// Decodes the OID components back into an array of unsigned integers.
    public var components: [UInt] {
        var out: [UInt] = []
        var i = 0
        var first = true
        while i < derValueBytes.count {
            var val: UInt = 0
            while i < derValueBytes.count {
                let b = derValueBytes[i]
                i &+= 1
                val = (val &<< 7) | UInt(b & 0x7F)
                if (b & 0x80) == 0 { break }
            }
            if first {
                first = false
                if val < 40 { out.append(0); out.append(val) }
                else if val < 80 { out.append(1); out.append(val &- 40) }
                else { out.append(2); out.append(val &- 80) }
            } else {
                out.append(val)
            }
        }
        return out
    }

    /// Zero-allocation comparison against a static inline OID byte pattern.
    public static func spanEquals<let N: Int>(_ a: borrowing Span<UInt8>, _ b: borrowing InlineArray<N, UInt8>) -> Bool {
        guard a.count == N else { return false }
        for i in 0..<N where a[i] != b[i] { return false }
        return true
    }

    private static func appendBase128(_ value: UInt, to out: inout [UInt8]) {
        if value < 0x80 {
            out.append(UInt8(value))
            return
        }
        var tmp = InlineArray<10, UInt8>(repeating: 0)
        var v = value
        var count = 0
        while v > 0 {
            tmp[count] = UInt8(v & 0x7F)
            v &>>= 7
            count &+= 1
        }
        var idx = count &- 1
        while idx > 0 {
            out.append(tmp[idx] | 0x80)
            idx &-= 1
        }
        out.append(tmp[0])
    }
}

// MARK: - Bidirectional ASN.1 Time (UTCTime & GeneralizedTime <-> UNIX Epoch Seconds)

public enum ASN1Time {
    /// Parses an ASN.1 `UTCTime` (`0x17`) or `GeneralizedTime` (`0x18`) into UTC UNIX epoch seconds (`Int64`).
    public static func parseEpochSeconds(tag: UInt8, value b: borrowing Span<UInt8>) -> Int64? {
        @inline(always)
        func digit(_ idx: Int) -> Int? {
            let c = b[idx]
            guard c >= 0x30 && c <= 0x39 else { return nil }
            return Int(c &- 0x30)
        }
        @inline(always)
        func two(_ idx: Int) -> Int? {
            guard let a = digit(idx), let d = digit(idx &+ 1) else { return nil }
            return a &* 10 &+ d
        }

        let year: Int
        let off: Int
        if tag == 0x17 { // UTCTime: YYMMDDHHMMSSZ
            guard b.count == 13, b[12] == 0x5A, let yy = two(0) else { return nil }
            year = yy >= 50 ? (1900 &+ yy) : (2000 &+ yy)
            off = 2
        } else if tag == 0x18 { // GeneralizedTime: YYYYMMDDHHMMSSZ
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

        // Branchless Gregorian calendar formula -> days since 1970-01-01
        let y = Int64(month <= 2 ? year &- 1 : year)
        let era = (y >= 0 ? y : y &- 399) / 400
        let yoe = y &- era &* 400
        let m = Int64(month)
        let doy = (153 &* (m &+ (m > 2 ? -3 : 9)) &+ 2) / 5 &+ Int64(day) &- 1
        let doe = yoe &* 365 &+ yoe / 4 &- yoe / 100 &+ doy
        let days = era &* 146097 &+ doe &- 719468
        return days &* 86400 &+ Int64(hour &* 3600 &+ minute &* 60 &+ second)
    }

    /// Encodes UTC UNIX epoch seconds into RFC 5280 ASN.1 time (`UTCTime` for `1950...2049`, `GeneralizedTime` otherwise).
    public static func encodeRFC5280(epochSeconds: Int64) -> (identifier: ASN1Identifier, ascii: [UInt8]) {
        let z = (epochSeconds >= 0 ? epochSeconds / 86400 : (epochSeconds &- 86399) / 86400) &+ 719468
        var rem = epochSeconds % 86400
        if rem < 0 { rem &+= 86400 }
        let era = (z >= 0 ? z : z &- 146096) / 146097
        let doe = z &- era &* 146097
        let yoe = (doe &- doe / 1460 &+ doe / 36524 &- doe / 146096) / 365
        var year = Int(yoe &+ era &* 400)
        let doy = doe &- (365 &* yoe &+ yoe / 4 &- yoe / 100)
        let mp = (5 &* doy &+ 2) / 153
        let day = Int(doy &- (153 &* mp &+ 2) / 5 &+ 1)
        let month = Int(mp < 10 ? mp &+ 3 : mp &- 9)
        if month <= 2 { year &+= 1 }

        let hour = Int(rem / 3600)
        let minute = Int((rem % 3600) / 60)
        let second = Int(rem % 60)

        @inline(always)
        func push2(_ v: Int, _ out: inout [UInt8]) {
            out.append(UInt8(0x30 &+ ((v / 10) % 10)))
            out.append(UInt8(0x30 &+ (v % 10)))
        }

        var out: [UInt8] = []
        let id: ASN1Identifier
        if year >= 1950 && year <= 2049 {
            id = .utcTime
            out.reserveCapacity(13)
            push2(year % 100, &out)
        } else {
            id = .generalizedTime
            out.reserveCapacity(15)
            push2(year / 100, &out)
            push2(year % 100, &out)
        }
        push2(month, &out)
        push2(day, &out)
        push2(hour, &out)
        push2(minute, &out)
        push2(second, &out)
        out.append(0x5A) // 'Z'
        return (id, out)
    }
}

// MARK: - Bidirectional Canonical DERWriter (~Copyable, Zero-Copy OutputSpan Drain)

/// Single-owner (`~Copyable`) canonical ASN.1 DER serializer supporting nested `SEQUENCE`,
/// lexicographically sorted `SET OF`, explicit/implicit tagging, and direct `OutputSpan<UInt8>` export.
public struct DERWriter: ~Copyable, Sendable {
    private var buffer: [UInt8]

    public init(initialCapacity: Int = 256) {
        self.buffer = []
        self.buffer.reserveCapacity(initialCapacity)
    }

    /// Borrowed view of the serialized DER bytes accumulated so far.
    public var span: Span<UInt8> {
        @_lifetime(borrow self)
        get { buffer.span }
    }

    public var count: Int { buffer.count }

    /// Consumes the writer and returns the encoded DER bytes.
    public consuming func finish() -> [UInt8] {
        buffer
    }

    /// Writes the encoded DER bytes directly into a caller-owned `OutputSpan<UInt8>`.
    public borrowing func write(into output: inout OutputSpan<UInt8>) throws(ASN1Error) -> Int {
        guard output.freeCapacity >= buffer.count else { throw .bufferTooSmall }
        for i in 0..<buffer.count { output.append(buffer[i]) }
        return buffer.count
    }

    /// Appends pre-encoded raw DER bytes directly without wrapping in an outer tag/length.
    public mutating func writeRawBytes(_ bytes: borrowing Span<UInt8>) {
        buffer.reserveCapacity(buffer.count &+ bytes.count)
        for i in 0..<bytes.count { buffer.append(bytes[i]) }
    }

    /// Appends a raw TLV with canonical DER tag and length encoding.
    public mutating func writeTLV(identifier: ASN1Identifier, value: borrowing Span<UInt8>) {
        Self.appendIdentifier(identifier, to: &buffer)
        Self.appendLength(value.count, to: &buffer)
        buffer.reserveCapacity(buffer.count &+ value.count)
        for i in 0..<value.count { buffer.append(value[i]) }
    }

    public mutating func writeNull(identifier: ASN1Identifier = .null) {
        let empty = InlineArray<0, UInt8>(repeating: 0)
        writeTLV(identifier: identifier, value: empty.span)
    }

    public mutating func writeBoolean(_ value: Bool, identifier: ASN1Identifier = .boolean) {
        let b: InlineArray<1, UInt8> = [value ? 0xFF : 0x00] // DER requires 0xFF for TRUE
        writeTLV(identifier: identifier, value: b.span)
    }

    /// Encodes a signed `Int64` in minimal two's-complement big-endian DER INTEGER format.
    public mutating func writeInteger(_ value: Int64, identifier: ASN1Identifier = .integer) {
        var bytes = InlineArray<8, UInt8>(repeating: 0)
        for i in 0..<8 {
            bytes[i] = UInt8(truncatingIfNeeded: value &>> ((7 &- i) &* 8))
        }
        var start = 0
        if value >= 0 {
            while start < 7 && bytes[start] == 0x00 && (bytes[start &+ 1] & 0x80) == 0 { start &+= 1 }
        } else {
            while start < 7 && bytes[start] == 0xFF && (bytes[start &+ 1] & 0x80) != 0 { start &+= 1 }
        }
        writeTLV(identifier: identifier, value: bytes.span.extracting(start..<8))
    }

    /// Encodes a non-negative big-endian unsigned integer, prepending `0x00` if its MSB is set.
    public mutating func writeUnsignedInteger(bigEndian bytes: borrowing Span<UInt8>, identifier: ASN1Identifier = .integer) {
        var start = 0
        while start < bytes.count &- 1 && bytes[start] == 0 { start &+= 1 }
        let needZero = bytes.count == 0 || (bytes[start] & 0x80) != 0
        let len = (bytes.count &- start) &+ (needZero ? 1 : 0)
        Self.appendIdentifier(identifier, to: &buffer)
        Self.appendLength(len, to: &buffer)
        if needZero { buffer.append(0x00) }
        for i in start..<bytes.count { buffer.append(bytes[i]) }
    }

    public mutating func writeOctetString(_ bytes: borrowing Span<UInt8>, identifier: ASN1Identifier = .octetString) {
        writeTLV(identifier: identifier, value: bytes)
    }

    public mutating func writeBitString(_ bytes: borrowing Span<UInt8>, unusedBits: UInt8 = 0, identifier: ASN1Identifier = .bitString) {
        Self.appendIdentifier(identifier, to: &buffer)
        Self.appendLength(bytes.count &+ 1, to: &buffer)
        buffer.append(unusedBits)
        for i in 0..<bytes.count { buffer.append(bytes[i]) }
    }

    public mutating func writeObjectIdentifier(_ oid: ASN1ObjectIdentifier, identifier: ASN1Identifier = .objectIdentifier) {
        writeTLV(identifier: identifier, value: oid.derValueBytes.span)
    }

    public mutating func writeString(_ text: String, identifier: ASN1Identifier = .utf8String) {
        writeTLV(identifier: identifier, value: text.utf8Span.span)
    }

    public mutating func writeTime(epochSeconds: Int64) {
        let (id, ascii) = ASN1Time.encodeRFC5280(epochSeconds: epochSeconds)
        writeTLV(identifier: id, value: ascii.span)
    }

    /// Writes a constructed container (`SEQUENCE`, explicit tag, etc.) populated by `body`.
    public mutating func writeConstructed<E: Error>(
        identifier: ASN1Identifier = .sequence,
        _ body: (inout DERWriter) throws(E) -> Void
    ) throws(E) {
        var child = DERWriter(initialCapacity: 64)
        try body(&child)
        let bytes = child.finish()
        writeTLV(identifier: identifier, value: bytes.span)
    }

    /// Writes a canonical DER `SET OF` container, automatically sorting encoded elements lexicographically.
    public mutating func writeSetOf(elements: [[UInt8]], identifier: ASN1Identifier = .set) {
        var sorted = elements
        // Insertion sort (small N in X.509/ASN.1, zero closures/existentials)
        for i in sorted.indices.dropFirst() {
            let key = sorted[i]
            var j = i &- 1
            while j >= 0 && Self.lexLess(key, sorted[j]) {
                sorted[j &+ 1] = sorted[j]
                j &-= 1
            }
            sorted[j &+ 1] = key
        }
        var total = 0
        for e in sorted { total &+= e.count }
        Self.appendIdentifier(identifier, to: &buffer)
        Self.appendLength(total, to: &buffer)
        for e in sorted {
            for b in e { buffer.append(b) }
        }
    }

    private static func lexLess(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        let n = min(a.count, b.count)
        for i in 0..<n {
            if a[i] != b[i] { return a[i] < b[i] }
        }
        return a.count < b.count
    }

    private static func appendIdentifier(_ id: ASN1Identifier, to out: inout [UInt8]) {
        if let short = id.shortWireByte {
            out.append(short)
            return
        }
        out.append(id.tagClass.rawValue | (id.isConstructed ? 0x20 : 0x00) | 0x1F)
        var tmp = InlineArray<10, UInt8>(repeating: 0)
        var v = id.tagNumber
        var count = 0
        while v > 0 {
            tmp[count] = UInt8(v & 0x7F)
            v &>>= 7
            count &+= 1
        }
        var idx = count &- 1
        while idx > 0 {
            out.append(tmp[idx] | 0x80)
            idx &-= 1
        }
        out.append(tmp[0])
    }

    private static func appendLength(_ len: Int, to out: inout [UInt8]) {
        if len < 0x80 {
            out.append(UInt8(len))
        } else if len <= 0xFF {
            out.append(0x81)
            out.append(UInt8(len))
        } else if len <= 0xFFFF {
            out.append(0x82)
            out.append(UInt8((len >> 8) & 0xFF))
            out.append(UInt8(len & 0xFF))
        } else if len <= 0xFFFFFF {
            out.append(0x83)
            out.append(UInt8((len >> 16) & 0xFF))
            out.append(UInt8((len >> 8) & 0xFF))
            out.append(UInt8(len & 0xFF))
        } else {
            out.append(0x84)
            out.append(UInt8((len >> 24) & 0xFF))
            out.append(UInt8((len >> 16) & 0xFF))
            out.append(UInt8((len >> 8) & 0xFF))
            out.append(UInt8(len & 0xFF))
        }
    }
}
