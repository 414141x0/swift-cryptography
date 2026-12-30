# ``CryptoCore``

A constant-time, Apple Silicon ARMv8 Crypto/NEON & DIT-accelerated pure Embedded Swift cryptography library with **zero external dependencies**, zero Apple frameworks, and zero `unsafe` code.

## Overview

`CryptoCore` is the pure cryptographic math kernel of `swift-cryptography`, cleanly separated from networking vocabulary (`NetTypes`), ASN.1/DER/PEM (`ASN1`), and X.509/PKI policy (`CryptoX509`). It compiles cleanly in pure Embedded Swift (`-enable-experimental-feature Embedded`, `-strict-memory-safety`, `-warnings-as-errors`) on both macOS and iOS (`arm64-apple-ios27.0`, `apple-a15`):

- **Apple Silicon Hardware DIT**: ``TimingSafeScope`` enables ARM64 `PSTATE.DIT` via `<timingsafe.h>` (`timingsafe_enable_if_supported`) and restores it deterministically in `deinit` or via `discard self`.
- **Zeroizing Secret Ownership**: ``SymmetricKey`` and ``SharedSecret`` are single-owner `~Copyable` types that deterministically overwrite secret material in place via `memset_s` on `deinit`, paired with stack-allocated `InlineArray`-backed ``SecretBytes``.
- **ARMv8 Crypto ISA & Zero-Allocation AEAD**:
  - ``SHA256``, ``SHA384``, and ``SHA512`` use hardware ARMv8 / ARMv8.2 SHA instructions (`SHA256H`/`SHA256H2`/`SHA512H`/`SHA512H2`) via safe-interop `RawSpan` C shims (`CTimingSafe`).
  - ``AESGCM`` / ``AES/GCM`` uses 4-way stitched ARMv8 `AESE`/`AESMC` + 4-way Karatsuba `PMULL` GHASH with zero-allocation caller-owned `MutableSpan` `seal`/`open` APIs.
  - ``ChaCha20Poly1305`` / ``ChaChaPoly`` uses spill-free 4-block NEON `vtrn`/`vzip` ChaCha20 + 4-way radix-2^44 Poly1305 with zero-allocation caller-owned `MutableSpan` `seal`/`open` APIs.
- **Dedicated 4-Limb P-256, X25519, Ed25519 & Post-Quantum ML-KEM-768**:
  - Constant-time radix-2^51 ``Curve25519`` (RFC 7748) and constant-time ``Ed25519`` signing & verification (RFC 8032).
  - Dedicated 4-limb `UInt64` Montgomery ``P256`` (`-p^-1 mod 2^64 == 1`, Jacobian `a = -3` doubling, constant-time 4-bit windowed scalar multiplication), ``P384`` (whose key agreement is not constant-time), and 2048/4096-bit ``RSA`` PSS & PKCS#1 v1.5 (RFC 8017).
  - FIPS 202 ``KeccakSponge`` (SHA3-256, SHA3-512, SHAKE128, SHAKE256), FIPS 203 ``MLKEM768``, and IETF ``X25519MLKEM768`` (`0x11EC`) hybrid post-quantum key exchange.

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

### Hashing, MAC, SHA-3 & Key Derivation
- ``HashFunction``
- ``Digest``
- ``SHA256``
- ``SHA384``
- ``SHA512``
- ``Insecure``
- ``KeccakSponge``
- ``HMAC``
- ``HKDF``

### Authenticated Encryption
- ``AES``
- ``ChaChaPoly``
- ``ChaCha20Poly1305``
- ``AESGCM``

### Classical & Post-Quantum Key Agreement & Signatures
- ``Curve25519``
- ``Ed25519``
- ``P256``
- ``P384``
- ``RSA``
- ``MLKEM768``
- ``X25519MLKEM768``
