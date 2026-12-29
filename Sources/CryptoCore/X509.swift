// X509.swift — Zero-copy ASN.1 DER parser, pure Embedded Swift PEM/Base64 decoder,
// and full X.509 certificate chain + hostname SAN cryptographic validator.

// MARK: - Zero-Copy ASN.1 DER Scanner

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

/// Non-escapable streaming ASN.1 DER cursor.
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
        guard let (len, valStart) = parseDERLength(bytes, at: position &+ 1),
              valStart &+ len <= bytes.count
        else { return nil }
        position = valStart &+ len
        return DERElement(tag: tag, fullRange: start..<position, value: bytes.extracting(valStart..<position))
    }
}

// MARK: - X.509 Public Key & Signature Types

/// Public key algorithm and raw key bytes extracted from an X.509 `SubjectPublicKeyInfo`.
public enum X509PublicKey: Equatable, Sendable {
    case rsa(der: [UInt8])
    case ecP256(sec1: [UInt8])
    case ecP384(sec1: [UInt8])
    case ed25519(raw32: [UInt8])
}

/// X.509 certificate signature algorithm OIDs supported for chain verification.
public enum X509SignatureAlgorithm: UInt8, Equatable, Sendable {
    case rsaPKCS1SHA256 = 0
    case rsaPKCS1SHA384 = 1
    case rsaPKCS1SHA512 = 2
    case ecdsaSHA256 = 3
    case ecdsaSHA384 = 4
    case ed25519 = 5
    case unknown = 255
}

/// Parsed X.509 v3 certificate ready for TLS 1.3 `CertificateVerify` and chain validation.
public struct X509Certificate: Sendable {
    public let tbsBytes: [UInt8]
    public let subjectDER: [UInt8]
    public let issuerDER: [UInt8]
    public let publicKey: X509PublicKey
    public let signatureAlgorithm: X509SignatureAlgorithm
    public let signatureBytes: [UInt8]
    public let dnsNames: [String]
    public let commonName: String

    // Known DER OID byte encodings (stored purely in __TEXT,__const via InlineArray — zero heap allocation, zero swift_once)
    private static let oidRSA: InlineArray<9, UInt8> = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]
    private static let oidECPublicKey: InlineArray<7, UInt8> = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
    private static let oidP256: InlineArray<8, UInt8> = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    private static let oidP384: InlineArray<5, UInt8> = [0x2B, 0x81, 0x04, 0x00, 0x22]
    private static let oidEd25519: InlineArray<3, UInt8> = [0x2B, 0x65, 0x70]

    private static let oidSha256WithRSA: InlineArray<9, UInt8> = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]
    private static let oidSha384WithRSA: InlineArray<9, UInt8> = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C]
    private static let oidSha512WithRSA: InlineArray<9, UInt8> = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D]
    private static let oidECDSASha256: InlineArray<8, UInt8> = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]
    private static let oidECDSASha384: InlineArray<8, UInt8> = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03]
    private static let oidCommonName: InlineArray<3, UInt8> = [0x55, 0x04, 0x03]
    private static let oidSubjectAltName: InlineArray<3, UInt8> = [0x55, 0x1D, 0x11]

    private static func copySpan(_ s: borrowing Span<UInt8>) -> [UInt8] {
        [UInt8](capacity: s.count) { out in
            for i in 0..<s.count { out.append(s[i]) }
        }
    }

    private static func bytesEqual<let N: Int>(_ a: borrowing Span<UInt8>, _ b: borrowing InlineArray<N, UInt8>) -> Bool {
        guard a.count == N else { return false }
        for i in 0..<N where a[i] != b[i] { return false }
        return true
    }

    /// Parses a DER-encoded X.509 certificate, returning `nil` if malformed or using an unsupported key type.
    public init?(der bytes: Span<UInt8>) {
        var top = DERReader(bytes)
        guard let certSeq = top.next(), certSeq.tag == 0x30 else { return nil }
        var inner = DERReader(certSeq.value)
        guard let tbsElem = inner.next(), tbsElem.tag == 0x30,
              let sigAlgElem = inner.next(), sigAlgElem.tag == 0x30,
              let sigBitsElem = inner.next(), sigBitsElem.tag == 0x03,
              sigBitsElem.value.count >= 2
        else { return nil }

        let tbsSlice = certSeq.value.extracting(tbsElem.fullRange)
        self.tbsBytes = Self.copySpan(tbsSlice)

        var saReader = DERReader(sigAlgElem.value)
        let saOID = saReader.next()
        var sigAlg = X509SignatureAlgorithm.unknown
        if let oid = saOID, oid.tag == 0x06 {
            if Self.bytesEqual(oid.value, Self.oidSha256WithRSA) { sigAlg = .rsaPKCS1SHA256 }
            else if Self.bytesEqual(oid.value, Self.oidSha384WithRSA) { sigAlg = .rsaPKCS1SHA384 }
            else if Self.bytesEqual(oid.value, Self.oidSha512WithRSA) { sigAlg = .rsaPKCS1SHA512 }
            else if Self.bytesEqual(oid.value, Self.oidECDSASha256) { sigAlg = .ecdsaSHA256 }
            else if Self.bytesEqual(oid.value, Self.oidECDSASha384) { sigAlg = .ecdsaSHA384 }
            else if Self.bytesEqual(oid.value, Self.oidEd25519) { sigAlg = .ed25519 }
        }
        self.signatureAlgorithm = sigAlg
        self.signatureBytes = Self.copySpan(sigBitsElem.value.extracting(1..<sigBitsElem.value.count))

        var tbs = DERReader(tbsElem.value)
        guard var field = tbs.next() else { return nil }
        if field.tag == 0xA0 {
            guard let next = tbs.next() else { return nil }
            field = next
        }
        guard field.tag == 0x02,
              let _ = tbs.next(),
              let issuerElem = tbs.next(), issuerElem.tag == 0x30,
              let _ = tbs.next(),
              let subjectElem = tbs.next(), subjectElem.tag == 0x30,
              let spkiElem = tbs.next(), spkiElem.tag == 0x30,
              let parsedKey = Self.parseSPKI(spkiElem.value)
        else { return nil }

        self.issuerDER = Self.copySpan(tbsElem.value.extracting(issuerElem.fullRange))
        self.subjectDER = Self.copySpan(tbsElem.value.extracting(subjectElem.fullRange))
        self.commonName = Self.extractCommonName(subjectElem.value)
        self.publicKey = parsedKey

        var dns: [String] = []
        while let opt = tbs.next() {
            if opt.tag == 0xA3 {
                var extOuter = DERReader(opt.value)
                if let extSeq = extOuter.next(), extSeq.tag == 0x30 {
                    var extList = DERReader(extSeq.value)
                    while let ext = extList.next(), ext.tag == 0x30 {
                        var er = DERReader(ext.value)
                        if let oid = er.next(), oid.tag == 0x06, Self.bytesEqual(oid.value, Self.oidSubjectAltName) {
                            var valElem = er.next()
                            if let v = valElem, v.tag == 0x01 { valElem = er.next() }
                            if let octet = valElem, octet.tag == 0x04 {
                                Self.parseSANDNSNames(octet.value, into: &dns)
                            }
                        }
                    }
                }
            }
        }
        self.dnsNames = dns
    }

    private static func parseSPKI(_ spki: Span<UInt8>) -> X509PublicKey? {
        var r = DERReader(spki)
        guard let algSeq = r.next(), algSeq.tag == 0x30,
              let bitStr = r.next(), bitStr.tag == 0x03, bitStr.value.count >= 2
        else { return nil }
        let keyBytes = copySpan(bitStr.value.extracting(1..<bitStr.value.count))

        var ar = DERReader(algSeq.value)
        guard let oid = ar.next(), oid.tag == 0x06 else { return nil }
        if bytesEqual(oid.value, oidRSA) { return .rsa(der: keyBytes) }
        if bytesEqual(oid.value, oidEd25519) { return .ed25519(raw32: keyBytes) }
        if bytesEqual(oid.value, oidECPublicKey), let curve = ar.next(), curve.tag == 0x06 {
            if bytesEqual(curve.value, oidP256) { return .ecP256(sec1: keyBytes) }
            if bytesEqual(curve.value, oidP384) { return .ecP384(sec1: keyBytes) }
        }
        return nil
    }

    private static func extractCommonName(_ nameSeq: Span<UInt8>) -> String {
        var r = DERReader(nameSeq)
        while let rdn = r.next(), rdn.tag == 0x31 {
            var sr = DERReader(rdn.value)
            while let atv = sr.next(), atv.tag == 0x30 {
                var ar = DERReader(atv.value)
                if let oid = ar.next(), oid.tag == 0x06, bytesEqual(oid.value, oidCommonName),
                   let val = ar.next()
                {
                    let bytes = copySpan(val.value)
                    return String(decoding: bytes, as: UTF8.self)
                }
            }
        }
        return ""
    }

    private static func parseSANDNSNames(_ octets: Span<UInt8>, into out: inout [String]) {
        var r = DERReader(octets)
        guard let seq = r.next(), seq.tag == 0x30 else { return }
        var gr = DERReader(seq.value)
        while let entry = gr.next() {
            if entry.tag == 0x82 { // dNSName [2] IMPLICIT IA5String
                out.append(String(decoding: copySpan(entry.value), as: UTF8.self))
            }
        }
    }

    /// Checks whether this certificate's SAN DNS entries (or CN fallback) match `hostname` (RFC 6125 wildcards supported).
    public func matchesHostname(_ hostname: String) -> Bool {
        let candidates = dnsNames.isEmpty ? (commonName.isEmpty ? [] : [commonName]) : dnsNames
        for pattern in candidates {
            if Self.hostnameMatches(pattern: pattern, host: hostname) { return true }
        }
        return false
    }

    private static func hostnameMatches(pattern: String, host: String) -> Bool {
        let p = pattern.utf8Span.span
        let h = host.utf8Span.span
        if p.count == h.count {
            var eq = true
            for i in 0..<p.count {
                let a = (p[i] >= 0x41 && p[i] <= 0x5A) ? (p[i] | 0x20) : p[i]
                let b = (h[i] >= 0x41 && h[i] <= 0x5A) ? (h[i] | 0x20) : h[i]
                if a != b { eq = false; break }
            }
            if eq { return true }
        }
        // Single-label wildcard: `*.example.com` matches `sub.example.com` (not `a.b.example.com`)
        guard p.count >= 3, p[0] == 0x2A, p[1] == 0x2E else { return false }
        let suffix = p.extracting(1..<p.count) // `.example.com`
        guard h.count > suffix.count else { return false }
        let prefixLen = h.count &- suffix.count
        for i in 0..<prefixLen where h[i] == 0x2E { return false } // wildcard must not span dots
        for i in 0..<suffix.count {
            let a = (suffix[i] >= 0x41 && suffix[i] <= 0x5A) ? (suffix[i] | 0x20) : suffix[i]
            let b = (h[prefixLen &+ i] >= 0x41 && h[prefixLen &+ i] <= 0x5A) ? (h[prefixLen &+ i] | 0x20) : h[prefixLen &+ i]
            if a != b { return false }
        }
        return true
    }

    /// Cryptographically verifies that `self` was signed by `issuerCert`'s public key.
    public func verifySigned(by issuerCert: X509Certificate) -> Bool {
        let msg = tbsBytes.span
        let sig = signatureBytes.span
        switch (signatureAlgorithm, issuerCert.publicKey) {
        case (.rsaPKCS1SHA256, .rsa(let der)):
            return RSA.verifyPKCS1v15(signature: sig, message: msg, publicKeyDER: der.span, hash: .sha256)
        case (.rsaPKCS1SHA384, .rsa(let der)):
            return RSA.verifyPKCS1v15(signature: sig, message: msg, publicKeyDER: der.span, hash: .sha384)
        case (.rsaPKCS1SHA512, .rsa(let der)):
            return RSA.verifyPKCS1v15(signature: sig, message: msg, publicKeyDER: der.span, hash: .sha512)
        case (.ecdsaSHA256, .ecP256(let sec1)):
            return P256.verifyDER(signature: sig, message: msg, publicKeySEC1: sec1.span)
        case (.ecdsaSHA384, .ecP384(let sec1)):
            return P384.verifyDER(signature: sig, message: msg, publicKeySEC1: sec1.span)
        case (.ed25519, .ed25519(let raw32)):
            return Ed25519.verify(signature: sig, message: msg, publicKey: raw32.span)
        default:
            return false
        }
    }
}

// MARK: - Pure Embedded Swift PEM Trust Store & Chain Verifier

/// Trusted root CA certificate bundle loaded from PEM text (e.g. `/etc/ssl/cert.pem`) with zero Apple frameworks.
public struct X509TrustStore: Sendable {
    private var roots: [X509Certificate] = []

    /// Total number of trusted root certificates loaded.
    public var count: Int { roots.count }

    /// Creates an empty trust store.
    public init() {}

    /// Parses all `-----BEGIN CERTIFICATE-----` blocks from a PEM byte span.
    public init(pemBytes: borrowing Span<UInt8>) {
        self.init()
        loadPEM(pemBytes)
    }

    /// Appends all valid certificates from a PEM byte span.
    public mutating func loadPEM(_ pem: borrowing Span<UInt8>) {
        let beginStr = "-----BEGIN CERTIFICATE-----"
        let endStr = "-----END CERTIFICATE-----"
        let beginMarker = beginStr.utf8Span.span
        let endMarker = endStr.utf8Span.span
        var pos = 0
        while let bIdx = findSubspan(in: pem, from: pos, needle: beginMarker) {
            let bodyStart = bIdx &+ beginMarker.count
            guard let eIdx = findSubspan(in: pem, from: bodyStart, needle: endMarker) else { break }
            let der = decodeBase64(pem.extracting(bodyStart..<eIdx))
            if let cert = X509Certificate(der: der.span) {
                roots.append(cert)
            }
            pos = eIdx &+ endMarker.count
        }
    }

    /// Verifies `chain` (`chain[0]` = server leaf) for `hostname` up to a trusted root in this store.
    public func verifyChain(_ chain: [X509Certificate], hostname: String) -> Bool {
        guard let leaf = chain.first, leaf.matchesHostname(hostname) else { return false }

        var current = leaf
        for i in 1..<chain.count {
            let next = chain[i]
            if current.issuerDER == next.subjectDER && current.verifySigned(by: next) {
                if roots.contains(where: { $0.subjectDER == next.subjectDER && $0.tbsBytes == next.tbsBytes }) {
                    return true
                }
                current = next
            }
        }
        for root in roots where root.subjectDER == current.issuerDER {
            if current.verifySigned(by: root) { return true }
        }
        for root in roots where root.subjectDER == leaf.subjectDER && root.tbsBytes == leaf.tbsBytes {
            return true
        }
        return false
    }

    private func findSubspan(in hay: borrowing Span<UInt8>, from start: Int, needle: borrowing Span<UInt8>) -> Int? {
        guard needle.count > 0, hay.count >= start &+ needle.count else { return nil }
        let limit = hay.count &- needle.count
        var i = start
        while i <= limit {
            if hay[i] == needle[0] {
                var ok = true
                for j in 1..<needle.count where hay[i &+ j] != needle[j] { ok = false; break }
                if ok { return i }
            }
            i &+= 1
        }
        return nil
    }

    private func decodeBase64(_ input: borrowing Span<UInt8>) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity((input.count * 3) / 4)
        var acc: UInt32 = 0
        var bits = 0
        for i in 0..<input.count {
            let b = input[i]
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
                out.append(UInt8(truncatingIfNeeded: acc &>> UInt32(bits)))
            }
        }
        return out
    }
}
