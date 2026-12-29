// Certificate.swift — Single-buffer slice-backed X.509 v3 certificate model layered over `ASN1`, `NetTypes`, and `CryptoCore`.
// Parses validity windows, BasicConstraints, SubjectPublicKeyInfo SHA-256 pins, SAN DNS + typed `IPAddress` entries,
// and RFC 6125 hostname/IP matching with zero duplicate per-field heap allocations.

public import ASN1
public import CryptoCore
public import NetTypes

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

/// Certificate validity window in UTC UNIX epoch seconds (`notBefore ... notAfter`).
public struct X509Validity: Equatable, Sendable {
    public let notBefore: Int64
    public let notAfter: Int64

    public init(notBefore: Int64, notAfter: Int64) {
        self.notBefore = notBefore
        self.notAfter = notAfter
    }

    /// Returns `true` if `epochSeconds` falls within `[notBefore, notAfter]`.
    public func contains(epochSeconds: Int64) -> Bool {
        epochSeconds >= notBefore && epochSeconds <= notAfter
    }
}

/// Parsed X.509 v3 `BasicConstraints` extension (`2.5.29.19`).
public struct X509BasicConstraints: Equatable, Sendable {
    public let isCA: Bool
    public let pathLenConstraint: Int?

    public init(isCA: Bool = false, pathLenConstraint: Int? = nil) {
        self.isCA = isCA
        self.pathLenConstraint = pathLenConstraint
    }
}

/// Parsed X.509 v3 certificate retaining a single owning `derBytes` buffer with zero-copy slice ranges
/// for `tbsBytes`, `subjectDER`, `issuerDER`, and `signatureBytes`.
public struct X509Certificate: Sendable {
    /// Complete DER-encoded X.509 certificate bytes.
    public let derBytes: [UInt8]
    private let tbsRange: Range<Int>
    private let subjectRange: Range<Int>
    private let issuerRange: Range<Int>
    private let signatureRange: Range<Int>

    public let validity: X509Validity?
    public let basicConstraints: X509BasicConstraints
    public let publicKey: X509PublicKey
    /// SHA-256 fingerprint of the certificate's complete DER `SubjectPublicKeyInfo` (for SPKI pinning).
    public let spkiSHA256: SHA256Digest
    public let signatureAlgorithm: X509SignatureAlgorithm
    public let dnsNames: [String]
    /// Typed IPv4 / IPv6 Subject Alternative Name entries (`NetTypes.IPAddress`).
    public let ipAddresses: [IPAddress]
    public let commonName: String

    /// Zero-copy span over the `TBSCertificate` DER bytes.
    public var tbsSpan: Span<UInt8> {
        @_lifetime(borrow self)
        get { derBytes.span.extracting(tbsRange) }
    }

    /// Zero-copy span over the Subject `Name` DER bytes.
    public var subjectSpan: Span<UInt8> {
        @_lifetime(borrow self)
        get { derBytes.span.extracting(subjectRange) }
    }

    /// Zero-copy span over the Issuer `Name` DER bytes.
    public var issuerSpan: Span<UInt8> {
        @_lifetime(borrow self)
        get { derBytes.span.extracting(issuerRange) }
    }

    /// Zero-copy span over the raw certificate signature bytes (unused-bits header stripped).
    public var signatureSpan: Span<UInt8> {
        @_lifetime(borrow self)
        get { derBytes.span.extracting(signatureRange) }
    }

    // Known DER OID byte encodings in __TEXT,__const (zero heap init)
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
    private static let oidBasicConstraints: InlineArray<3, UInt8> = [0x55, 0x1D, 0x13]

    private static func copySpan(_ s: borrowing Span<UInt8>) -> [UInt8] {
        [UInt8](capacity: s.count) { out in
            for i in 0..<s.count { out.append(s[i]) }
        }
    }

    /// Parses a DER-encoded X.509 v3 certificate from a borrowed byte span.
    public init?(der bytes: borrowing Span<UInt8>) {
        let owned = Self.copySpan(bytes)
        self.init(takingDER: owned)
    }

    /// Parses a DER-encoded X.509 v3 certificate taking ownership of `derBytes` with zero redundant buffer copies.
    public init?(takingDER owned: consuming [UInt8]) {
        let bytes = owned.span
        var top = DERCursor(bytes)
        guard let certSeq = try? top.expect(.sequence),
              var inner = try? certSeq.enter(),
              let tbsElem = try? inner.expect(.sequence),
              let sigAlgElem = try? inner.expect(.sequence),
              let sigBitsElem = try? inner.expect(.bitString),
              sigBitsElem.value.count >= 2,
              sigBitsElem.value[0] == 0x00
        else { return nil }

        let certValBase = certSeq.valueRange.lowerBound
        let tbsRangeAbs = (certValBase &+ tbsElem.fullRange.lowerBound)..<(certValBase &+ tbsElem.fullRange.upperBound)
        let sigRangeAbs = (certValBase &+ sigBitsElem.valueRange.lowerBound &+ 1)..<(certValBase &+ sigBitsElem.valueRange.upperBound)

        var sigAlg = X509SignatureAlgorithm.unknown
        if var saReader = try? sigAlgElem.enter(), let oid = try? saReader.expect(.objectIdentifier) {
            if ASN1ObjectIdentifier.spanEquals(oid.value, Self.oidSha256WithRSA) { sigAlg = .rsaPKCS1SHA256 }
            else if ASN1ObjectIdentifier.spanEquals(oid.value, Self.oidSha384WithRSA) { sigAlg = .rsaPKCS1SHA384 }
            else if ASN1ObjectIdentifier.spanEquals(oid.value, Self.oidSha512WithRSA) { sigAlg = .rsaPKCS1SHA512 }
            else if ASN1ObjectIdentifier.spanEquals(oid.value, Self.oidECDSASha256) { sigAlg = .ecdsaSHA256 }
            else if ASN1ObjectIdentifier.spanEquals(oid.value, Self.oidECDSASha384) { sigAlg = .ecdsaSHA384 }
            else if ASN1ObjectIdentifier.spanEquals(oid.value, Self.oidEd25519) { sigAlg = .ed25519 }
        }

        guard var tbs = try? tbsElem.enter() else { return nil }
        _ = try? tbs.optionalExplicit(tagNumber: 0) // optional version [0] EXPLICIT
        guard (try? tbs.expect(.integer)) != nil, // serialNumber
              (try? tbs.expect(.sequence)) != nil, // signature algorithm
              let issuerElem = try? tbs.expect(.sequence),
              let validityElem = try? tbs.expect(.sequence),
              let subjectElem = try? tbs.expect(.sequence),
              let spkiElem = try? tbs.expect(.sequence),
              let parsedKey = Self.parseSPKI(spkiElem.value)
        else { return nil }

        let tbsValBase = certValBase &+ tbsElem.valueRange.lowerBound
        let issuerRangeAbs = (tbsValBase &+ issuerElem.fullRange.lowerBound)..<(tbsValBase &+ issuerElem.fullRange.upperBound)
        let subjectRangeAbs = (tbsValBase &+ subjectElem.fullRange.lowerBound)..<(tbsValBase &+ subjectElem.fullRange.upperBound)
        let spkiHash = SHA256.hash(data: tbsElem.value.extracting(spkiElem.fullRange))
        let parsedValidity = Self.parseValidity(validityElem.value)
        let parsedCN = Self.extractCommonName(subjectElem.value)

        var dns: [String] = []
        var ips: [IPAddress] = []
        var bc = X509BasicConstraints()
        while let opt = try? tbs.next() {
            if opt.identifier == .contextSpecific(3, constructed: true),
               var extOuter = try? opt.enter(),
               var extList = try? extOuter.enter(.sequence)
            {
                while let ext = try? extList.next(), ext.identifier == .sequence {
                    guard var er = try? ext.enter(),
                          let oid = try? er.expect(.objectIdentifier)
                    else { continue }
                    var valElem = try? er.next()
                    if let v = valElem, v.identifier == .boolean { valElem = try? er.next() }
                    guard let octet = valElem, octet.identifier == .octetString else { continue }

                    if ASN1ObjectIdentifier.spanEquals(oid.value, Self.oidSubjectAltName) {
                        Self.parseSAN(octet.value, dns: &dns, ips: &ips)
                    } else if ASN1ObjectIdentifier.spanEquals(oid.value, Self.oidBasicConstraints) {
                        if let parsedBC = Self.parseBasicConstraints(octet.value) { bc = parsedBC }
                    }
                }
            }
        }

        self.derBytes = owned
        self.tbsRange = tbsRangeAbs
        self.issuerRange = issuerRangeAbs
        self.subjectRange = subjectRangeAbs
        self.signatureRange = sigRangeAbs
        self.validity = parsedValidity
        self.basicConstraints = bc
        self.publicKey = parsedKey
        self.spkiSHA256 = spkiHash
        self.signatureAlgorithm = sigAlg
        self.dnsNames = dns
        self.ipAddresses = ips
        self.commonName = parsedCN
    }

    private static func parseValidity(_ valSeq: Span<UInt8>) -> X509Validity? {
        var r = DERCursor(valSeq)
        guard let nb = try? r.next(), let na = try? r.next(),
              let notBefore = ASN1Time.parseEpochSeconds(tag: nb.tag, value: nb.value),
              let notAfter = ASN1Time.parseEpochSeconds(tag: na.tag, value: na.value)
        else { return nil }
        return X509Validity(notBefore: notBefore, notAfter: notAfter)
    }

    private static func parseBasicConstraints(_ octets: Span<UInt8>) -> X509BasicConstraints? {
        var r = DERCursor(octets)
        guard var inner = try? r.enter(.sequence) else { return nil }
        var isCA = false
        var pathLen: Int? = nil
        if let first = try? inner.next() {
            if first.identifier == .boolean && first.value.count == 1 {
                isCA = first.value[0] != 0
                if let second = try? inner.next(), second.identifier == .integer, second.value.count >= 1, second.value.count <= 4 {
                    var v = 0
                    for i in 0..<second.value.count { v = (v &<< 8) | Int(second.value[i]) }
                    pathLen = v
                }
            } else if first.identifier == .integer && first.value.count >= 1 && first.value.count <= 4 {
                var v = 0
                for i in 0..<first.value.count { v = (v &<< 8) | Int(first.value[i]) }
                pathLen = v
            }
        }
        return X509BasicConstraints(isCA: isCA, pathLenConstraint: pathLen)
    }

    private static func parseSPKI(_ spki: Span<UInt8>) -> X509PublicKey? {
        var r = DERCursor(spki)
        guard let algSeq = try? r.expect(.sequence),
              let bitStr = try? r.expect(.bitString),
              bitStr.value.count >= 2, bitStr.value[0] == 0x00,
              var ar = try? algSeq.enter(),
              let oid = try? ar.expect(.objectIdentifier)
        else { return nil }

        let keyBytes = copySpan(bitStr.value.extracting(1..<bitStr.value.count))
        if ASN1ObjectIdentifier.spanEquals(oid.value, oidRSA) { return .rsa(der: keyBytes) }
        if ASN1ObjectIdentifier.spanEquals(oid.value, oidEd25519) { return .ed25519(raw32: keyBytes) }
        if ASN1ObjectIdentifier.spanEquals(oid.value, oidECPublicKey), let curve = try? ar.expect(.objectIdentifier) {
            if ASN1ObjectIdentifier.spanEquals(curve.value, oidP256) { return .ecP256(sec1: keyBytes) }
            if ASN1ObjectIdentifier.spanEquals(curve.value, oidP384) { return .ecP384(sec1: keyBytes) }
        }
        return nil
    }

    private static func extractCommonName(_ nameSeq: Span<UInt8>) -> String {
        var r = DERCursor(nameSeq)
        while let rdn = try? r.next(), rdn.identifier == .set {
            guard var sr = try? rdn.enter() else { continue }
            while let atv = try? sr.next(), atv.identifier == .sequence {
                guard var ar = try? atv.enter(),
                      let oid = try? ar.expect(.objectIdentifier),
                      ASN1ObjectIdentifier.spanEquals(oid.value, oidCommonName),
                      let val = try? ar.next()
                else { continue }
                return String(decoding: copySpan(val.value), as: UTF8.self)
            }
        }
        return ""
    }

    private static func parseSAN(_ octets: Span<UInt8>, dns: inout [String], ips: inout [IPAddress]) {
        var r = DERCursor(octets)
        guard var gr = try? r.enter(.sequence) else { return }
        while let entry = try? gr.next() {
            if entry.identifier == .contextSpecific(2, constructed: false) {
                dns.append(String(decoding: copySpan(entry.value), as: UTF8.self))
            } else if entry.identifier == .contextSpecific(7, constructed: false),
                      let ip = IPAddress(bytes: entry.value)
            {
                ips.append(ip)
            }
        }
    }

    /// Checks whether this certificate matches an `IPAddress` against its SAN `iPAddress` entries.
    public func matchesIPAddress(_ address: IPAddress) -> Bool {
        ipAddresses.contains(address)
    }

    /// Checks whether this certificate matches `hostname` (either as an `IPAddress` SAN or RFC 6125 DNS/wildcard SAN).
    public func matchesHostname(_ hostname: String) -> Bool {
        if let ip = IPAddress(hostname) {
            return matchesIPAddress(ip)
        }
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
        guard p.count >= 3, p[0] == 0x2A, p[1] == 0x2E else { return false }
        let suffix = p.extracting(1..<p.count)
        guard h.count > suffix.count else { return false }
        let prefixLen = h.count &- suffix.count
        for i in 0..<prefixLen where h[i] == 0x2E { return false }
        for i in 0..<suffix.count {
            let a = (suffix[i] >= 0x41 && suffix[i] <= 0x5A) ? (suffix[i] | 0x20) : suffix[i]
            let b = (h[prefixLen &+ i] >= 0x41 && h[prefixLen &+ i] <= 0x5A) ? (h[prefixLen &+ i] | 0x20) : h[prefixLen &+ i]
            if a != b { return false }
        }
        return true
    }

    /// Zero-copy comparison of two DER byte spans.
    static func spansEqual(_ a: borrowing Span<UInt8>, _ b: borrowing Span<UInt8>) -> Bool {
        guard a.count == b.count else { return false }
        for i in 0..<a.count where a[i] != b[i] { return false }
        return true
    }

    /// Cryptographically verifies that `self` was signed by `issuerCert`'s public key.
    public func verifySigned(by issuerCert: X509Certificate) -> Bool {
        let msg = tbsSpan
        let sig = signatureSpan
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
