# ``CryptoX509``

Pure Embedded Swift X.509 v3 certificate parsing and PKI trust policy evaluation built on ``CryptoCore``, ``ASN1``, and ``NetTypes``.

## Overview

`CryptoX509` separates X.509 certificate validation and PKI trust evaluation cleanly from ``CryptoCore``'s mathematical primitives and ``ASN1``'s general DER/PEM codec:

- **Single-Buffer X.509 v3 Model (`X509Certificate`)**: Retains one owning `derBytes` buffer with zero-copy `Span<UInt8>` views (`tbsSpan`, `subjectSpan`, `issuerSpan`, `signatureSpan`), `validity`, `BasicConstraints`, `SubjectAltName` DNS & typed ``IPAddress`` entries, and `spkiSHA256` pin digests.
- **Declarative Trust Evaluation (`CertificateTrustPolicy`, `X509TrustStore`)**: Evaluates chains against hostname/IP SANs, wall-clock validity, CA extensions, chain depth bounds, and optional SPKI pins with structured ``TrustEvaluationResult`` diagnostics and SIMD-accelerated PEM loading via ``PEMDocument``.

## Topics

### Certificates & Trust Evaluation
- ``X509Certificate``
- ``X509PublicKey``
- ``X509SignatureAlgorithm``
- ``X509Validity``
- ``X509BasicConstraints``
- ``CertificateTrustPolicy``
- ``TrustEvaluationResult``
- ``TrustFailureReason``
- ``X509TrustStore``
