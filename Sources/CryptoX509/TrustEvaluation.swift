// TrustEvaluation.swift — Declarative PKI certificate trust policy, structured evaluation results,
// and SIMD-accelerated PEM trust anchor store (`X509TrustStore`) layered on `ASN1` + `NetTypes` + `CryptoCore`.

public import ASN1
public import CryptoCore

/// Declarative PKI validation policy controlling hostname/IP matching, validity time, CA constraints, and SPKI pins.
public struct CertificateTrustPolicy: Sendable {
    /// Expected TLS server hostname or IP literal (`nil` skips hostname verification).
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

/// Trusted root CA certificate bundle loaded via `ASN1`'s SIMD-accelerated `PEMDocument` & `SIMDBase64`.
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

    /// Parses all `-----BEGIN CERTIFICATE-----` blocks from a PEM byte span using 64-byte SIMD scanning + 16-byte SIMD Base64.
    public init(pemBytes: borrowing Span<UInt8>) {
        self.init()
        loadPEM(pemBytes)
    }

    /// Adds a single trusted root certificate.
    public mutating func append(_ root: X509Certificate) {
        roots.append(root)
    }

    /// Appends all valid certificates from a PEM byte span via `ASN1.PEMDocument`.
    public mutating func loadPEM(_ pem: borrowing Span<UInt8>) {
        let docs = PEMDocument.parseAll(from: pem, discriminator: "CERTIFICATE")
        roots.reserveCapacity(roots.count &+ docs.count)
        for doc in docs {
            if let cert = X509Certificate(takingDER: doc.derBytes) {
                roots.append(cert)
            }
        }
    }

    private func isRootAnchor(_ cert: X509Certificate) -> Bool {
        for r in roots {
            if X509Certificate.spansEqual(r.subjectSpan, cert.subjectSpan),
               X509Certificate.spansEqual(r.tbsSpan, cert.tbsSpan)
            {
                return true
            }
        }
        return false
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
        var anchored = isRootAnchor(leaf)

        if !anchored {
            for i in 1..<chain.count {
                let next = chain[i]
                if X509Certificate.spansEqual(current.issuerSpan, next.subjectSpan) && current.verifySigned(by: next) {
                    if let now = policy.evaluationTime, let v = next.validity, !v.contains(epochSeconds: now) {
                        return .untrusted(.expiredOrNotYetValid)
                    }
                    let isTrustedRoot = isRootAnchor(next)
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
            for root in roots where X509Certificate.spansEqual(root.subjectSpan, current.issuerSpan) {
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
}
