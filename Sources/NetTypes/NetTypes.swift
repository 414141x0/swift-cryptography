// NetTypes.swift — Zero-dependency pure Embedded Swift networking vocabulary primitives:
// ByteOrder, Port, IPv4Address, IPv6Address, and IPAddress.
// Stack-allocated InlineArray storage, zero heap allocation, strict RFC 791/4291/5952/6335 validation.

// MARK: - ByteOrder

/// Byte ordering for numeric wire conversions.
@frozen
public enum ByteOrder: UInt8, Equatable, Hashable, Sendable {
    case bigEndian = 0
    case littleEndian = 1

    /// Native byte order of the current CPU architecture.
    @inline(always)
    public static var native: ByteOrder {
        #if _endian(big)
        return .bigEndian
        #else
        return .littleEndian
        #endif
    }
}

// MARK: - Port (RFC 6335)

/// A 16-bit transport port number (`0...65535`, RFC 6335).
@frozen
public struct Port: Equatable, Hashable, Comparable, Sendable, ExpressibleByIntegerLiteral, CustomStringConvertible, LosslessStringConvertible {
    /// Canonical host-order port value.
    public var rawValue: UInt16

    @inline(always)
    public init(rawValue: UInt16) {
        self.rawValue = rawValue
    }

    /// Creates a port from a 16-bit integer in the specified `byteOrder`.
    @inline(always)
    public init(numericValue: UInt16, byteOrder: ByteOrder = .native) {
        switch byteOrder {
        case .bigEndian: self.rawValue = UInt16(bigEndian: numericValue)
        case .littleEndian: self.rawValue = UInt16(littleEndian: numericValue)
        }
    }

    /// Creates a port from an `Int`, trapping if outside `0...65535`.
    @inline(always)
    public init(_ value: Int) {
        guard let v = UInt16(exactly: value) else {
            preconditionFailure("Port must be in 0...65535")
        }
        self.rawValue = v
    }

    @inline(always)
    public init(integerLiteral value: UInt16) {
        self.rawValue = value
    }

    /// Parses a canonical decimal port string (`"0"` through `"65535"`, rejecting leading zeros like `"080"`).
    public init?(_ description: String) {
        let s = description.utf8Span.span
        guard s.count >= 1, s.count <= 5 else { return nil }
        if s.count > 1 && s[0] == 0x30 { return nil }
        var acc = 0
        for i in 0..<s.count {
            let c = s[i]
            guard c >= 0x30 && c <= 0x39 else { return nil }
            acc = acc &* 10 &+ Int(c &- 0x30)
        }
        guard acc <= 65535 else { return nil }
        self.rawValue = UInt16(acc)
    }

    /// Network-order (big-endian) 16-bit representation.
    public var networkOrder: UInt16 { rawValue.bigEndian }

    public var description: String { String(rawValue) }

    public static func < (lhs: Port, rhs: Port) -> Bool { lhs.rawValue < rhs.rawValue }

    // Common transport ports
    public static let any: Port = 0
    public static let dns: Port = 53
    public static let http: Port = 80
    public static let https: Port = 443
    public static let quic: Port = 443
}

// MARK: - IPv4Address (RFC 791)

/// A 32-bit IPv4 address stored inline as 4 network-order bytes (`InlineArray<4, UInt8>`).
@frozen
public struct IPv4Address: Equatable, Hashable, Sendable, CustomStringConvertible, LosslessStringConvertible {
    /// Four bytes in network byte order (most significant byte first).
    public var bytes: InlineArray<4, UInt8>

    @inline(always)
    public init(_ first: UInt8, _ second: UInt8, _ third: UInt8, _ fourth: UInt8) {
        self.bytes = [first, second, third, fourth]
    }

    @inline(always)
    public init(bytes: InlineArray<4, UInt8>) {
        self.bytes = bytes
    }

    /// Creates an IPv4 address from exactly 4 network-order bytes.
    public init?(bytes span: borrowing Span<UInt8>) {
        guard span.count == 4 else { return nil }
        self.bytes = [span[0], span[1], span[2], span[3]]
    }

    /// Creates an IPv4 address from a 32-bit integer in `byteOrder`.
    @inline(always)
    public init(numericValue: UInt32, byteOrder: ByteOrder = .native) {
        let host: UInt32 = switch byteOrder {
        case .bigEndian: UInt32(bigEndian: numericValue)
        case .littleEndian: UInt32(littleEndian: numericValue)
        }
        self.bytes = [
            UInt8(truncatingIfNeeded: host &>> 24),
            UInt8(truncatingIfNeeded: host &>> 16),
            UInt8(truncatingIfNeeded: host &>> 8),
            UInt8(truncatingIfNeeded: host),
        ]
    }

    /// Host-order 32-bit numeric value (e.g. `0x7F000001` for `127.0.0.1`).
    public var numericValue: UInt32 {
        UInt32(bigEndian: bytes.span.bytes.load(fromByteOffset: 0, as: UInt32.self))
    }

    public var span: Span<UInt8> {
        @_lifetime(borrow self)
        get { bytes.span }
    }

    public var isLoopback: Bool { bytes[0] == 127 }
    public var isUnspecified: Bool { numericValue == 0 }
    public var isLinkLocal: Bool { bytes[0] == 169 && bytes[1] == 254 }
    public var isPrivate: Bool {
        bytes[0] == 10 || (bytes[0] == 172 && (bytes[1] & 0xF0) == 16) || (bytes[0] == 192 && bytes[1] == 168)
    }

    public static let loopback = IPv4Address(127, 0, 0, 1)
    public static let any = IPv4Address(0, 0, 0, 0)
    public static let broadcast = IPv4Address(255, 255, 255, 255)

    /// Strict RFC 791 dotted-decimal parser rejecting octal-ambiguous leading zeros.
    public init?(_ description: String) {
        guard let parsed = Self.parseUTF8(description.utf8Span.span) else { return nil }
        self = parsed
    }

    public static func parseUTF8(_ s: borrowing Span<UInt8>) -> IPv4Address? {
        guard s.count >= 7, s.count <= 15 else { return nil }
        var out = InlineArray<4, UInt8>(repeating: 0)
        var octet = 0
        var val = 0
        var digits = 0
        for i in 0..<s.count {
            let b = s[i]
            if b == 0x2E { // '.'
                guard digits > 0, octet < 3 else { return nil }
                out[octet] = UInt8(val)
                octet &+= 1
                val = 0
                digits = 0
            } else if b >= 0x30 && b <= 0x39 {
                if digits == 1 && val == 0 { return nil } // reject leading zero
                digits &+= 1
                guard digits <= 3 else { return nil }
                val = val &* 10 &+ Int(b &- 0x30)
                guard val <= 255 else { return nil }
            } else {
                return nil
            }
        }
        guard octet == 3, digits > 0 else { return nil }
        out[3] = UInt8(val)
        return IPv4Address(bytes: out)
    }

    public var description: String {
        "\(bytes[0]).\(bytes[1]).\(bytes[2]).\(bytes[3])"
    }

    public static func == (lhs: IPv4Address, rhs: IPv4Address) -> Bool {
        lhs.numericValue == rhs.numericValue
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(numericValue)
    }
}

// MARK: - IPv6Address (RFC 4291 / RFC 5952)

/// A 128-bit IPv6 address stored inline as 16 network-order bytes (`InlineArray<16, UInt8>`).
@frozen
public struct IPv6Address: Equatable, Hashable, Sendable, CustomStringConvertible, LosslessStringConvertible {
    /// Sixteen bytes in network byte order.
    public var bytes: InlineArray<16, UInt8>

    public init(
        _ s0: UInt16, _ s1: UInt16, _ s2: UInt16, _ s3: UInt16,
        _ s4: UInt16, _ s5: UInt16, _ s6: UInt16, _ s7: UInt16
    ) {
        self.bytes = [
            UInt8(s0 >> 8), UInt8(s0 & 0xFF), UInt8(s1 >> 8), UInt8(s1 & 0xFF),
            UInt8(s2 >> 8), UInt8(s2 & 0xFF), UInt8(s3 >> 8), UInt8(s3 & 0xFF),
            UInt8(s4 >> 8), UInt8(s4 & 0xFF), UInt8(s5 >> 8), UInt8(s5 & 0xFF),
            UInt8(s6 >> 8), UInt8(s6 & 0xFF), UInt8(s7 >> 8), UInt8(s7 & 0xFF),
        ]
    }

    @inline(always)
    public init(bytes: InlineArray<16, UInt8>) {
        self.bytes = bytes
    }

    public init?(bytes span: borrowing Span<UInt8>) {
        guard span.count == 16 else { return nil }
        var arr = InlineArray<16, UInt8>(repeating: 0)
        for i in 0..<16 { arr[i] = span[i] }
        self.bytes = arr
    }

    public init(numericValue: UInt128, byteOrder: ByteOrder = .native) {
        let host: UInt128 = switch byteOrder {
        case .bigEndian: UInt128(bigEndian: numericValue)
        case .littleEndian: UInt128(littleEndian: numericValue)
        }
        var arr = InlineArray<16, UInt8>(repeating: 0)
        for i in 0..<16 {
            arr[i] = UInt8(truncatingIfNeeded: host &>> UInt128((15 &- i) &* 8))
        }
        self.bytes = arr
    }

    public var numericValue: UInt128 {
        UInt128(bigEndian: bytes.span.bytes.load(fromByteOffset: 0, as: UInt128.self))
    }

    public var span: Span<UInt8> {
        @_lifetime(borrow self)
        get { bytes.span }
    }

    public var isLoopback: Bool { numericValue == 1 }
    public var isUnspecified: Bool { numericValue == 0 }
    public var isIPv4Mapped: Bool {
        for i in 0..<10 where bytes[i] != 0 { return false }
        return bytes[10] == 0xFF && bytes[11] == 0xFF
    }

    public var ipv4Mapped: IPv4Address? {
        guard isIPv4Mapped else { return nil }
        return IPv4Address(bytes[12], bytes[13], bytes[14], bytes[15])
    }

    public static let loopback = IPv6Address(0, 0, 0, 0, 0, 0, 0, 1)
    public static let any = IPv6Address(0, 0, 0, 0, 0, 0, 0, 0)

    public init?(_ description: String) {
        guard let parsed = Self.parseUTF8(description.utf8Span.span) else { return nil }
        self = parsed
    }

    /// Parses RFC 4291 IPv6 text including `::` compression and embedded dotted IPv4 tail.
    public static func parseUTF8(_ s: borrowing Span<UInt8>) -> IPv6Address? {
        guard s.count >= 2, s.count <= 45 else { return nil }
        var head = InlineArray<8, UInt16>(repeating: 0)
        var headCount = 0
        var tail = InlineArray<8, UInt16>(repeating: 0)
        var tailCount = 0
        var sawDoubleColon = false
        var pos = 0

        @inline(always)
        func hexVal(_ b: UInt8) -> UInt16? {
            if b >= 0x30 && b <= 0x39 { return UInt16(b &- 0x30) }
            if b >= 0x61 && b <= 0x66 { return UInt16(b &- 0x61 &+ 10) }
            if b >= 0x41 && b <= 0x46 { return UInt16(b &- 0x41 &+ 10) }
            return nil
        }

        if s[0] == 0x3A {
            guard s.count >= 2, s[1] == 0x3A else { return nil }
            sawDoubleColon = true
            pos = 2
            if pos == s.count { return .any }
        }

        while pos < s.count {
            // Check for embedded IPv4 tail (e.g. ::ffff:192.0.2.1)
            var hasDot = false
            var segEnd = pos
            while segEnd < s.count && s[segEnd] != 0x3A {
                if s[segEnd] == 0x2E { hasDot = true }
                segEnd &+= 1
            }
            if hasDot {
                guard let v4 = IPv4Address.parseUTF8(s.extracting(pos..<s.count)) else { return nil }
                let hi = (UInt16(v4.bytes[0]) &<< 8) | UInt16(v4.bytes[1])
                let lo = (UInt16(v4.bytes[2]) &<< 8) | UInt16(v4.bytes[3])
                if sawDoubleColon {
                    guard headCount &+ tailCount &+ 2 <= 7 else { return nil }
                    tail[tailCount] = hi; tailCount &+= 1
                    tail[tailCount] = lo; tailCount &+= 1
                } else {
                    guard headCount == 6 else { return nil }
                    head[6] = hi; head[7] = lo; headCount = 8
                }
                pos = s.count
                break
            }

            let segLen = segEnd &- pos
            guard segLen >= 1, segLen <= 4 else { return nil }
            var val: UInt16 = 0
            for i in pos..<segEnd {
                guard let h = hexVal(s[i]) else { return nil }
                val = (val &<< 4) | h
            }
            if sawDoubleColon {
                guard headCount &+ tailCount < 7 else { return nil }
                tail[tailCount] = val
                tailCount &+= 1
            } else {
                guard headCount < 8 else { return nil }
                head[headCount] = val
                headCount &+= 1
            }
            pos = segEnd
            if pos < s.count {
                // Must be ':'
                pos &+= 1
                guard pos < s.count else { return nil } // trailing single ':'
                if s[pos] == 0x3A {
                    guard !sawDoubleColon else { return nil }
                    sawDoubleColon = true
                    pos &+= 1
                    if pos == s.count { break }
                }
            }
        }

        if !sawDoubleColon { guard headCount == 8 else { return nil } }
        var segs = InlineArray<8, UInt16>(repeating: 0)
        for i in 0..<headCount { segs[i] = head[i] }
        let tailStart = 8 &- tailCount
        for i in 0..<tailCount { segs[tailStart &+ i] = tail[i] }
        return IPv6Address(segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7])
    }

    /// Canonical RFC 5952 lowercase representation compressing the longest run of `>= 2` zero groups.
    public var description: String {
        if let v4 = ipv4Mapped { return "::ffff:\(v4)" }
        var segs = InlineArray<8, UInt16>(repeating: 0)
        for i in 0..<8 {
            segs[i] = (UInt16(bytes[i &* 2]) &<< 8) | UInt16(bytes[i &* 2 &+ 1])
        }
        var bestStart = -1, bestLen = 1
        var curStart = -1, curLen = 0
        for i in 0..<8 {
            if segs[i] == 0 {
                if curStart < 0 { curStart = i; curLen = 1 } else { curLen &+= 1 }
                if curLen > bestLen { bestStart = curStart; bestLen = curLen }
            } else {
                curStart = -1; curLen = 0
            }
        }
        var out = ""
        var i = 0
        while i < 8 {
            if i == bestStart {
                out += "::"
                i &+= bestLen
                continue
            }
            if i > 0 && i != bestStart &+ bestLen { out += ":" }
            out += String(segs[i], radix: 16)
            i &+= 1
        }
        return out
    }

    public static func == (lhs: IPv6Address, rhs: IPv6Address) -> Bool {
        lhs.numericValue == rhs.numericValue
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(numericValue)
    }
}

// MARK: - IPAddress

/// An IPv4 or IPv6 address.
@frozen
public enum IPAddress: Equatable, Hashable, Sendable, CustomStringConvertible, LosslessStringConvertible {
    case v4(IPv4Address)
    case v6(IPv6Address)

    public var ipv4: IPv4Address? {
        if case .v4(let a) = self { return a }
        return nil
    }

    public var ipv6: IPv6Address? {
        if case .v6(let a) = self { return a }
        return nil
    }

    /// Creates an `IPAddress` from 4 (IPv4) or 16 (IPv6) raw network-order bytes.
    public init?(bytes span: borrowing Span<UInt8>) {
        if let v4 = IPv4Address(bytes: span) {
            self = .v4(v4)
        } else if let v6 = IPv6Address(bytes: span) {
            self = .v6(v6)
        } else {
            return nil
        }
    }

    public init?(_ description: String) {
        if let v4 = IPv4Address(description) {
            self = .v4(v4)
        } else if let v6 = IPv6Address(description) {
            self = .v6(v6)
        } else {
            return nil
        }
    }

    public var description: String {
        switch self {
        case .v4(let a): a.description
        case .v6(let a): a.description
        }
    }
}
