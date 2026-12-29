// Certificate.swift — X.509 v3 certificate model with validity window, BasicConstraints,
// SubjectPublicKeyInfo SHA-256 pinning, SAN DNS/IP extraction, and RFC 6125 hostname matching.

public import CryptoCore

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

/// Parsed X.509 v3 certificate ready for PKI trust evaluation and TLS 1.3 `CertificateVerify`.
public struct X509Certificate: Sendable {
    public let tbsBytes: [UInt8]
    public let subjectDER: [UInt8]
    public let issuerDER: [UInt8]
    public let validity: X509Validity?
    public let basicConstraints: X509BasicConstraints
    public let publicKey: X509PublicKey
    /// SHA-256 fingerprint of the certificate's complete DER `SubjectPublicKeyInfo` (for HPKP / SPKI pinning).
    public let spkiSHA256: SHA256Digest
    public let signatureAlgorithm: X509SignatureAlgorithm
    public let signatureBytes: [UInt8]
    public let dnsNames: [String]
    public let ipAddresses: [[UInt8]]
    public let commonName: String

    // Known DER OID byte encodings (stored in __TEXT,__const via InlineArray — zero heap init, zero swift_once)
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
              sigBitsElem.value.count >= 2,
              sigBitsElem.value[0] == 0x00 // unused bits must be 0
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
              let _ = tbs.next(), // signature alg inside TBS
              let issuerElem = tbs.next(), issuerElem.tag == 0x30,
              let validityElem = tbs.next(), validityElem.tag == 0x30,
              let subjectElem = tbs.next(), subjectElem.tag == 0x30,
              let spkiElem = tbs.next(), spkiElem.tag == 0x30,
              let parsedKey = Self.parseSPKI(spkiElem.value)
        else { return nil }

        self.validity = Self.parseValidity(validityElem.value)
        self.issuerDER = Self.copySpan(tbsElem.value.extracting(issuerElem.fullRange))
        self.subjectDER = Self.copySpan(tbsElem.value.extracting(subjectElem.fullRange))
        self.commonName = Self.extractCommonName(subjectElem.value)
        self.publicKey = parsedKey
        self.spkiSHA256 = SHA256.hash(data: tbsElem.value.extracting(spkiElem.fullRange))

        var dns: [String] = []
        var ips: [[UInt8]] = []
        var bc = X509BasicConstraints()
        while let opt = tbs.next() {
            if opt.tag == 0xA3 {
                var extOuter = DERReader(opt.value)
                if let extSeq = extOuter.next(), extSeq.tag == 0x30 {
                    var extList = DERReader(extSeq.value)
                    while let ext = extList.next(), ext.tag == 0x30 {
                        var er = DERReader(ext.value)
                        guard let oid = er.next(), oid.tag == 0x06 else { continue }
                        var valElem = er.next()
                        if let v = valElem, v.tag == 0x01 { valElem = er.next() } // skip optional critical BOOLEAN
                        guard let octet = valElem, octet.tag == 0x04 else { continue }

                        if Self.bytesEqual(oid.value, Self.oidSubjectAltName) {
                            Self.parseSAN(octet.value, dns: &dns, ips: &ips)
                        } else if Self.bytesEqual(oid.value, Self.oidBasicConstraints) {
                            if let parsedBC = Self.parseBasicConstraints(octet.value) {
                                bc = parsedBC
                            }
                        }
                    }
                }
            }
        }
        self.dnsNames = dns
        self.ipAddresses = ips
        self.basicConstraints = bc
    }

    private static func parseValidity(_ valSeq: Span<UInt8>) -> X509Validity? {
        var r = DERReader(valSeq)
        guard let nb = r.next(), let na = r.next(),
              let notBefore = DERTime.parseEpochSeconds(tag: nb.tag, value: nb.value),
              let notAfter = DERTime.parseEpochSeconds(tag: na.tag, value: na.value)
        else { return nil }
        return X509Validity(notBefore: notBefore, notAfter: notAfter)
    }

    private static func parseBasicConstraints(_ octets: Span<UInt8>) -> X509BasicConstraints? {
        var r = DERReader(octets)
        guard let seq = r.next(), seq.tag == 0x30 else { return nil }
        var inner = DERReader(seq.value)
        var isCA = false
        var pathLen: Int? = nil
        if let first = inner.next() {
            if first.tag == 0x01 && first.value.count == 1 {
                isCA = first.value[0] != 0
                if let second = inner.next(), second.tag == 0x02, second.value.count >= 1, second.value.count <= 4 {
                    var v = 0
                    for i in 0..<second.value.count { v = (v &<< 8) | Int(second.value[i]) }
                    pathLen = v
                }
            } else if first.tag == 0x02 && first.value.count >= 1 && first.value.count <= 4 {
                var v = 0
                for i in 0..<first.value.count { v = (v &<< 8) | Int(first.value[i]) }
                pathLen = v
            }
        }
        return X509BasicConstraints(isCA: isCA, pathLenConstraint: pathLen)
    }

    private static func parseSPKI(_ spki: Span<UInt8>) -> X509PublicKey? {
        var r = DERReader(spki)
        guard let algSeq = r.next(), algSeq.tag == 0x30,
              let bitStr = r.next(), bitStr.tag == 0x03, bitStr.value.count >= 2, bitStr.value[0] == 0x00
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

    private static func parseSAN(_ octets: Span<UInt8>, dns: inout [String], ips: inout [[UInt8]]) {
        var r = DERReader(octets)
        guard let seq = r.next(), seq.tag == 0x30 else { return }
        var gr = DERReader(seq.value)
        while let entry = gr.next() {
            if entry.tag == 0x82 { // dNSName [2] IMPLICIT IA5String
                dns.append(String(decoding: copySpan(entry.value), as: UTF8.self))
            } else if entry.tag == 0x87 && (entry.value.count == 4 || entry.value.count == 16) { // iPAddress [7]
                ips.append(copySpan(entry.value))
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
