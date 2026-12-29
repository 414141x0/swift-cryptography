# ``CryptoCore``

A constant-time, Apple Silicon DIT-aware, SIMD-accelerated pure Embedded Swift cryptography library with zero Apple frameworks and zero `unsafe` code.

## Overview

`CryptoCore` provides formally-grounded cryptographic primitives designed for Embedded Swift (`-enable-experimental-feature Embedded`, `-strict-memory-safety`, `-warnings-as-errors`):

- **Apple Silicon Hardware DIT**: ``TimingSafeScope`` enables ARM64 `PSTATE.DIT` via `<timingsafe.h>` (`timingsafe_enable_if_supported`) and restores it deterministically in `deinit` or via `discard self`.
- **Zeroizing Secret Ownership**: ``SecretBytes`` (`InlineArray`) and ``SymmetricKey`` (`UniqueArray`) are `~Copyable` types that wipe secret material with `memset_s` on `deinit`.
- **SIMD & Zero-Table AEAD**: ``ChaCha20Poly1305`` executes NEON `SIMD4<UInt32>` quarter-rounds with radix-2^26 Poly1305; ``AESGCM`` computes AES SubBytes algebraically in `GF(2^8)` with zero lookup tables and branchless `GF(2^128)` GHASH.
- **Key Agreement & Signatures**: Constant-time radix-2^51 ``Curve25519`` (RFC 7748), constant-time NIST ``P256`` & ``P384`` ECDHE & ECDSA (FIPS 186-4), ``Ed25519`` (RFC 8032), and 2048/4096-bit ``RSA`` PSS & PKCS#1 v1.5 (RFC 8017) with full ``X509TrustStore`` chain and hostname verification.

## Topics

### Timing Safety & Secrets
- ``TimingSafeScope``
- ``withTimingSafeHardware(_:)``
- ``SecretBytes``
- ``SymmetricKey``
- ``CryptoError``
- ``constantTimeEqual(_:_:)``
- ``secureRandomBytes(count:)``

### Hashing, MAC & Key Derivation
- ``HashFunction``
- ``Digest``
- ``SHA256``
- ``SHA384``
- ``SHA512``
- ``HMAC``
- ``HKDF``

### Authenticated Encryption
- ``ChaCha20Poly1305``
- ``AESGCM``

### Key Agreement, Signatures & X.509
- ``Curve25519``
- ``Ed25519``
- ``P256``
- ``P384``
- ``RSA``
- ``X509Certificate``
- ``X509TrustStore``
