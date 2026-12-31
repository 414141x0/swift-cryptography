# ``ASN1``

Zero-allocation bidirectional ASN.1 DER/BER codec, canonical OID parser, RFC 5280 time codec, and SIMD-accelerated Base64 & PEM parser in pure Embedded Swift.

## Overview

`ASN1` depends solely on `SIMDKit` with zero Foundation and zero `unsafe` code:

- **Zero-Allocation Reading**: ``DERCursor`` and ``DERElement`` are `~Escapable` span cursors enforcing canonical DER length encodings, `SET OF` lexicographical ordering, and a hard nesting depth limit (`50`).
- **Bidirectional DER Writing**: ``DERWriter`` (`~Copyable`) encodes canonical DER primitives, nested `SEQUENCE`s, auto-sorted `SET OF` containers, and drains directly into `OutputSpan<UInt8>`.
- **Vectorized Base64 & PEM**: ``SIMDBase64`` reads and writes Base64 with lines and spaces by way of `SIMDKit`, and refuses what is damaged; ``PEMDocument`` locates encapsulation boundaries with 64-byte `RawSpan.firstByte` scans.

## Topics

### DER Reading & Writing
- ``DERCursor``
- ``DERElement``
- ``DERWriter``
- ``ASN1Identifier``
- ``ASN1Error``
- ``parseStrictDERLength(_:at:)``
- ``parseASN1Identifier(_:at:)``

### OIDs, Time, Base64 & PEM
- ``ASN1ObjectIdentifier``
- ``ASN1Time``
- ``SIMDBase64``
- ``PEMDocument``
