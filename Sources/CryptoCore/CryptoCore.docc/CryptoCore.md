# ``CryptoCore``

A constant-time, Apple Silicon DIT-aware, SIMD-accelerated pure Embedded Swift cryptography library with zero Apple frameworks and zero `unsafe` code.

## Overview

`CryptoCore` is the pure cryptographic math kernel of `swift-cryptography`, deliberately isolated from ASN.1/PKI parsing (see ``CryptoX509``) and network transport. It compiles cleanly in Embedded Swift (`-enable-experimental-feature Embedded`, `-strict-memory-safety`, `-warnings-as-errors`):

- **Apple Silicon Hardware DIT**: ``TimingSafeScope`` enables ARM64 `PSTATE.DIT` via `<timingsafe.h>` (`timingsafe_enable_if_supported`) and restores it deterministically in `deinit` or via `discard self`.
- **Zeroizing Secret Ownership**: ``SymmetricKey`` and ``SharedSecret`` are single-owner `~Copyable` types that deterministically overwrite secret material in place via `memset_s` on `deinit`, paired with stack-allocated `InlineArray`-backed ``SecretBytes``.
- **NEON SIMD & Zero-Table AEAD**: ``ChaCha20Poly1305`` / ``ChaChaPoly`` executes 4-block interleaved `SIMD4<UInt32>` NEON quarter-rounds (256 bytes/iteration, zero inter-round shuffles) with radix-2^26 Poly1305; ``AESGCM`` / ``AES/GCM`` computes all 16 AES SubBytes lanes algebraically in `GF(2^8)` via `SIMD16<UInt8>` with NEON `vqtbl1q_u8` `ShiftRows`/`MixColumns`, zero lookup tables, and branchless `GF(2^128)` GHASH.
- **Key Agreement & Signatures**: Constant-time radix-2^51 ``Curve25519`` (RFC 7748), constant-time NIST ``P256`` & ``P384`` ECDHE & ECDSA (FIPS 186-4), ``Ed25519`` (RFC 8032), and 2048/4096-bit ``RSA`` PSS & PKCS#1 v1.5 (RFC 8017).

## Topics

### Timing Safety & Secrets
- ``TimingSafeScope``
- ``withTimingSafeHardware(_:)``
- ``SecretBytes``
- ``SharedSecret``
- ``SymmetricKey``
- ``SymmetricKeySize``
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
- ``AES``
- ``ChaChaPoly``
- ``ChaCha20Poly1305``
- ``AESGCM``

### Key Agreement & Signatures
- ``Curve25519``
- ``Ed25519``
- ``P256``
- ``P384``
- ``RSA``
