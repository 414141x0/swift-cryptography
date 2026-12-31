// Base64 with lines, and PEM, the text form of certificates and keys.

import SIMDKit

/// Base64 as it stands in PEM: with spaces and new lines. For all else there is `SIMDKit.Base64`, which does the work here too.
public enum SIMDBase64 {
    /// Reads Base64, whatever spaces and new lines are in it.
    /// - Returns: Nothing if anything else is in it, or if a part is missing. A damaged certificate must not become another one.
    public static func decodeIgnoringWhitespace(_ input: borrowing Span<UInt8>) -> [UInt8] { Base64.decode(copy input, skippingSpace: true) ?? [] }

    /// Reads Base64 into `output`, which must have room for it.
    /// - Returns: How many bytes it is.
    public static func decodeIgnoringWhitespace(_ input: borrowing Span<UInt8>, into output: inout MutableSpan<UInt8>) -> Int {
        let bytes = decodeIgnoringWhitespace(input)
        for i in bytes.indices { output[i] = bytes[i] }
        return bytes.count
    }

    /// - Parameter lineLength: After how many letters a line ends, such as 64 in PEM. 0 makes one line without an end.
    public static func encode(_ input: borrowing Span<UInt8>, lineLength: Int = 0) -> [UInt8] {
        let text = Base64.encode(copy input)
        guard lineLength > 0 else { return text }
        var lines: [UInt8] = []
        lines.reserveCapacity(text.count &+ text.count / lineLength &+ 1)
        for start in stride(from: 0, to: text.count, by: lineLength) {
            lines += text[start..<min(start &+ lineLength, text.count)]
            lines.append(0x0A)
        }
        return lines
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

    /// Reads all documents of one kind, such as `"CERTIFICATE"`. Those that are damaged are left out.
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
