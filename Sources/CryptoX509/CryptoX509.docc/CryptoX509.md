# ``CryptoX509``

Pure Embedded Swift ASN.1 DER, X.509 v3 certificate parsing, and PKI trust policy evaluation built on ``CryptoCore`` and `SIMDKit`.

## Overview

`CryptoX509` separates PKI policy, ASN.1 DER decoding, validity time checking, `BasicConstraints` enforcement, and PEM trust anchor management cleanly from ``CryptoCore``'s raw mathematical primitives:

- **Strict Zero-Copy DER (`DERReader`, `DERElement`)**: Non-escapable `Span<UInt8>` TLV cursor enforcing canonical DER length encodings.
- **X.509 v3 Model (`X509Certificate`)**: Extracts `validity` (`UTCTime`/`GeneralizedTime`), `BasicConstraints` (`isCA`, `pathLenConstraint`), `SubjectAltName` (`dNSName` + `iPAddress`), and `spkiSHA256` pin fingerprints.
- **Declarative Trust Evaluation (`CertificateTrustPolicy`, `X509TrustStore`)**: Evaluates chains against hostname, wall-clock validity, CA extensions, chain depth bounds, and optional SPKI pins with structured ``TrustEvaluationResult`` diagnostics.

## Topics

### ASN.1 DER
- ``DERElement``
- ``DERReader``
- ``parseStrictDERLength(_:at:)``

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
