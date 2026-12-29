// TrustEvaluation.swift — Declarative PKI certificate trust policy, structured evaluation results,
// and SIMD-accelerated PEM trust anchor store (`X509TrustStore`).

public import CryptoCore
import SIMDKit

/// Declarative PKI validation policy controlling hostname matching, validity time, CA constraints, and SPKI pins.
public struct CertificateTrustPolicy: Sendable {
    /// Expected TLS server hostname (`nil` skips hostname verification).
    public var hostname: String?
    /// UTC UNIX epoch seconds at which certificate validity windows (`notBefore ... notAfter`) are evaluated (`nil` skips time checks).
    public var evaluationTime: Int64?
    /// When `true`, every intermediate CA along the chain must carry `BasicConstraints(cA: TRUE)`.
    public var requireCAExtension: Bool
    /// Maximum allowed certificate chain depth (default: `8`).
    public var maxChainDepth: Int
    /// Optional SPKI SHA-256 pin digests; when non-empty, at least one certificate in the verified chain must match.
    public var pinnedSPKISHA256: [SHA256Digest]

    public init(
        hostname: String? = nil,
        evaluationTime: Int64? = nil,
        requireCAExtension: Bool = true,
        maxChainDepth: Int = 8,
        pinnedSPKISHA256: [SHA256Digest] = []
    ) {
        self.hostname = hostname
        self.evaluationTime = evaluationTime
        self.requireCAExtension = requireCAExtension
        self.maxChainDepth = maxChainDepth
        self.pinnedSPKISHA256 = pinnedSPKISHA256
    }

    /// Standard TLS server authentication policy for `hostname` at optional UTC epoch `evaluationTime`.
    public static func tlsServer(hostname: String, evaluationTime: Int64? = nil) -> CertificateTrustPolicy {
        CertificateTrustPolicy(hostname: hostname, evaluationTime: evaluationTime, requireCAExtension: true, maxChainDepth: 8)
    }
}

/// Specific reason why certificate trust evaluation failed.
public enum TrustFailureReason: Equatable, Hashable, Sendable {
    case emptyChain
    case chainTooDeep
    case hostnameMismatch
    case expiredOrNotYetValid
    case missingBasicConstraintsCA
    case pathLengthConstraintExceeded
    case untrustedRoot
    case pinMismatch
}

/// Structured outcome of evaluating a peer certificate chain against a ``CertificateTrustPolicy``.
public enum TrustEvaluationResult: Equatable, Sendable {
    case trusted
    case untrusted(TrustFailureReason)

    public var isTrusted: Bool {
        if case .trusted = self { return true }
        return false
    }
}

/// Trusted root CA certificate bundle loaded from PEM text with SIMD-accelerated marker scanning and zero Apple frameworks.
public struct X509TrustStore: Sendable {
    private var roots: [X509Certificate] = []

    /// Total number of trusted root certificates loaded.
    public var count: Int { roots.count }

    /// Creates an empty trust store.
    public init() {}

    /// Creates a trust store from pre-parsed root certificates.
    public init(roots: [X509Certificate]) {
        self.roots = roots
    }

    /// Parses all `-----BEGIN CERTIFICATE-----` blocks from a PEM byte span.
    public init(pemBytes: borrowing Span<UInt8>) {
        self.init()
        loadPEM(pemBytes)
    }

    /// Adds a single trusted root certificate.
    public mutating func append(_ root: X509Certificate) {
        roots.append(root)
    }

    /// Appends all valid certificates from a PEM byte span using `SIMDKit` 64-byte scanning.
    public mutating func loadPEM(_ pem: borrowing Span<UInt8>) {
        let beginStr = "-----BEGIN CERTIFICATE-----"
        let endStr = "-----END CERTIFICATE-----"
        let beginMarker = beginStr.utf8Span.span
        let endMarker = endStr.utf8Span.span
        var pos = 0
        while let bIdx = findSubspan(in: pem, from: pos, needle: beginMarker) {
            let bodyStart = bIdx &+ beginMarker.count
            guard let eIdx = findSubspan(in: pem, from: bodyStart, needle: endMarker) else { break }
            let der = decodePEMBase64(pem.extracting(bodyStart..<eIdx))
            if let cert = X509Certificate(der: der.span) {
                roots.append(cert)
            }
            pos = eIdx &+ endMarker.count
        }
    }

    /// Evaluates `chain` (`chain[0]` = leaf) against `policy`, returning a detailed ``TrustEvaluationResult``.
    public func evaluate(_ chain: [X509Certificate], policy: CertificateTrustPolicy) -> TrustEvaluationResult {
        guard let leaf = chain.first else { return .untrusted(.emptyChain) }
        guard chain.count <= policy.maxChainDepth else { return .untrusted(.chainTooDeep) }
        if let host = policy.hostname, !leaf.matchesHostname(host) {
            return .untrusted(.hostnameMismatch)
        }
        if let now = policy.evaluationTime {
            if let v = leaf.validity, !v.contains(epochSeconds: now) {
                return .untrusted(.expiredOrNotYetValid)
            }
        }

        var verifiedChain: [X509Certificate] = [leaf]
        var current = leaf
        var intermediatesTraversed = 0
        var anchored = false

        // Direct leaf anchor check (self-signed pinned root)
        if roots.contains(where: { $0.subjectDER == leaf.subjectDER && $0.tbsBytes == leaf.tbsBytes }) {
            anchored = true
        }

        if !anchored {
            for i in 1..<chain.count {
                let next = chain[i]
                if current.issuerDER == next.subjectDER && current.verifySigned(by: next) {
                    if let now = policy.evaluationTime, let v = next.validity, !v.contains(epochSeconds: now) {
                        return .untrusted(.expiredOrNotYetValid)
                    }
                    let isTrustedRoot = roots.contains(where: { $0.subjectDER == next.subjectDER && $0.tbsBytes == next.tbsBytes })
                    if !isTrustedRoot {
                        if policy.requireCAExtension && !next.basicConstraints.isCA {
                            return .untrusted(.missingBasicConstraintsCA)
                        }
                        if let maxPath = next.basicConstraints.pathLenConstraint, intermediatesTraversed > maxPath {
                            return .untrusted(.pathLengthConstraintExceeded)
                        }
                        intermediatesTraversed &+= 1
                    }
                    verifiedChain.append(next)
                    if isTrustedRoot {
                        anchored = true
                        break
                    }
                    current = next
                }
            }
        }

        if !anchored {
            for root in roots where root.subjectDER == current.issuerDER {
                if current.verifySigned(by: root) {
                    if let now = policy.evaluationTime, let v = root.validity, !v.contains(epochSeconds: now) {
                        continue
                    }
                    verifiedChain.append(root)
                    anchored = true
                    break
                }
            }
        }

        guard anchored else { return .untrusted(.untrustedRoot) }

        if !policy.pinnedSPKISHA256.isEmpty {
            var matchedPin = false
            for cert in verifiedChain {
                if policy.pinnedSPKISHA256.contains(cert.spkiSHA256) {
                    matchedPin = true
                    break
                }
            }
            if !matchedPin { return .untrusted(.pinMismatch) }
        }

        return .trusted
    }

    /// Convenience boolean chain verifier for `hostname` with optional UTC epoch `evaluationTime`.
    public func verifyChain(_ chain: [X509Certificate], hostname: String, evaluationTime: Int64? = nil) -> Bool {
        evaluate(chain, policy: .tlsServer(hostname: hostname, evaluationTime: evaluationTime)).isTrusted
    }

    /// Uses `SIMDKit`'s 64-byte `RawSpan.firstByte` scanner to jump directly to candidate PEM marker dashes.
    private func findSubspan(in hay: borrowing Span<UInt8>, from start: Int, needle: borrowing Span<UInt8>) -> Int? {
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

    private func decodePEMBase64(_ input: borrowing Span<UInt8>) -> [UInt8] {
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
