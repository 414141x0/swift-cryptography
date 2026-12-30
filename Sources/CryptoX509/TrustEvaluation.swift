// TrustEvaluation.swift — Declarative PKI certificate trust policy, structured evaluation results,
// and SIMD-accelerated PEM trust anchor store (`X509TrustStore`) layered on `ASN1` + `NetTypes` + `CryptoCore`.

import ASN1
public import CryptoCore

/// Declarative PKI validation policy controlling hostname/IP matching, validity time, CA constraints, and SPKI pins.
public struct CertificateTrustPolicy: Sendable {
    /// Expected TLS server hostname or IP literal (`nil` skips hostname verification).
    public var hostname: String?
    /// UTC UNIX epoch seconds at which certificate validity windows (`notBefore ... notAfter`) are evaluated (`nil` skips time checks).
    public var evaluationTime: Int64?
    /// When `true`, every intermediate CA along the chain must carry `BasicConstraints(cA: TRUE)`.
    public var requireCAExtension: Bool
    /// Whether all of them must be meant for servers, where they say for what they are.
    public var requireServerUse: Bool
    /// Maximum allowed certificate chain depth (default: `8`).
    public var maxChainDepth: Int
    /// Optional SPKI SHA-256 pin digests; when non-empty, at least one certificate in the verified chain must match.
    public var pinnedSPKISHA256: [SHA256Digest]

    public init(
        hostname: String? = nil,
        evaluationTime: Int64? = nil,
        requireCAExtension: Bool = true,
        requireServerUse: Bool = false,
        maxChainDepth: Int = 8,
        pinnedSPKISHA256: [SHA256Digest] = []
    ) {
        self.hostname = hostname
        self.evaluationTime = evaluationTime
        self.requireCAExtension = requireCAExtension
        self.requireServerUse = requireServerUse
        self.maxChainDepth = maxChainDepth
        self.pinnedSPKISHA256 = pinnedSPKISHA256
    }

    /// Standard TLS server authentication policy for `hostname` at optional UTC epoch `evaluationTime`.
    public static func tlsServer(hostname: String, evaluationTime: Int64? = nil) -> CertificateTrustPolicy {
        CertificateTrustPolicy(hostname: hostname, evaluationTime: evaluationTime, requireServerUse: true)
    }
}

/// Specific reason why certificate trust evaluation failed.
public enum TrustFailureReason: Equatable, Hashable, Sendable {
    case emptyChain
    case chainTooDeep
    case hostnameMismatch
    case expiredOrNotYetValid
    /// One of them signed another, but isn't an authority, or its key isn't for that.
    case missingBasicConstraintsCA
    /// It says something that has to be understood, and isn't.
    case unsupportedExtension
    /// It is for something else, such as signing programs.
    case notForServers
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

    private func hasRoot(_ cert: X509Certificate) -> Bool { roots.contains { X509Certificate.spansEqual($0.tbsSpan, cert.tbsSpan) } }

    /// Evaluates `chain` (`chain[0]` = leaf) against `policy`, returning a detailed ``TrustEvaluationResult``.
    ///
    /// The others may come in any order, and there may be some that nobody needs. As soon as a root has signed what was reached, that is the end: so
    /// it also works where a server sends another certificate of a root, signed by an older one.
    public func evaluate(_ chain: [X509Certificate], policy: CertificateTrustPolicy) -> TrustEvaluationResult {
        guard let leaf = chain.first else { return .untrusted(.emptyChain) }
        guard chain.count <= policy.maxChainDepth else { return .untrusted(.chainTooDeep) }
        if let host = policy.hostname, !leaf.matchesHostname(host) { return .untrusted(.hostnameMismatch) }

        func isTime(_ c: X509Certificate) -> Bool { policy.evaluationTime.map { c.validity.contains(epochSeconds: $0) } ?? true }
        func fault(_ c: X509Certificate) -> TrustFailureReason? {
            if !isTime(c) { return .expiredOrNotYetValid }
            if !c.isUnderstood { return .unsupportedExtension }
            return policy.requireServerUse && !c.isForServers ? .notForServers : nil
        }
        func signed(_ c: X509Certificate, _ by: X509Certificate) -> Bool { X509Certificate.spansEqual(c.issuerSpan, by.subjectSpan) && c.verifySigned(by: by) }

        if let f = fault(leaf) { return .untrusted(f) }
        var path = [leaf], rest = Array(chain.dropFirst()), below = 0
        while !hasRoot(path[path.count - 1]) {
            let current = path[path.count - 1]
            if let root = roots.first(where: { isTime($0) && signed(current, $0) }) { path.append(root); break }
            guard let i = rest.firstIndex(where: { signed(current, $0) }) else { return .untrusted(.untrustedRoot) }
            let next = rest.remove(at: i)
            if let f = fault(next) { return .untrusted(f) }
            if policy.requireCAExtension, !next.basicConstraints.isCA || !next.canSignCertificates { return .untrusted(.missingBasicConstraintsCA) }
            if let most = next.basicConstraints.pathLenConstraint, below > most { return .untrusted(.pathLengthConstraintExceeded) }
            // One that signs itself anew doesn't count.
            if !X509Certificate.spansEqual(next.issuerSpan, next.subjectSpan) { below &+= 1 }
            path.append(next)
        }
        if !policy.pinnedSPKISHA256.isEmpty, !path.contains(where: { policy.pinnedSPKISHA256.contains($0.spkiSHA256) }) { return .untrusted(.pinMismatch) }
        return .trusted
    }

    /// Convenience boolean chain verifier for `hostname` with optional UTC epoch `evaluationTime`.
    public func verifyChain(_ chain: [X509Certificate], hostname: String, evaluationTime: Int64? = nil) -> Bool {
        evaluate(chain, policy: .tlsServer(hostname: hostname, evaluationTime: evaluationTime)).isTrusted
    }
}
