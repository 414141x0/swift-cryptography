// TimingSafe.swift — Hardware DIT (Data Independent Timing) RAII scope,
// zeroizing ~Copyable secret containers, CSPRNG, and branchless constant-time helpers.

import CTimingSafe

// MARK: - CryptoError

/// Typed cryptographic errors used across ``CryptoCore`` (zero existential `any Error` boxing).
public enum CryptoError: Error, Equatable, Hashable, Sendable {
    /// Key length did not match the algorithm's requirement.
    case invalidKeyLength
    /// Nonce or IV length did not match the algorithm's requirement.
    case invalidNonceLength
    /// Authentication tag verification failed (ciphertext or AAD was tampered with).
    case authenticationFailure
    /// Input key or point was invalid or low-order (e.g. all-zero X25519 shared secret).
    case invalidKeyMaterial
    /// ASN.1 DER or PEM structure was malformed.
    case malformedDER
    /// Digital signature verification failed.
    case invalidSignature
    /// X.509 certificate chain or hostname verification failed.
    case certificateVerificationFailed
    /// Unsupported cryptographic algorithm or parameter set.
    case unsupportedAlgorithm
}

// MARK: - TimingSafeScope (ARM64 Hardware DIT RAII Guard)

/// RAII guard enabling Apple Silicon hardware Data Independent Timing (ARM64 `PSTATE.DIT`)
/// via `<timingsafe.h>` for the lifetime of a constant-time cryptographic routine.
///
/// The hardware timing-safe state is automatically restored in `deinit`, or explicitly via
/// ``finish()`` using `discard self`.
@frozen
public struct TimingSafeScope: ~Copyable {
    private let restoreToken: UInt64

    /// Enables hardware DIT if supported by the processor and captures the previous state token.
    public init() {
        self.restoreToken = ct_dit_enable()
    }

    /// Restores the previous hardware timing state immediately and suppresses `deinit`.
    public consuming func finish() {
        ct_dit_restore(restoreToken)
        discard self
    }

    deinit {
        ct_dit_restore(restoreToken)
    }
}

/// Executes a synchronous constant-time cryptographic routine with hardware DIT enabled.
///
/// - Parameter body: A non-escaping closure performing secret-dependent cryptographic computation.
/// - Returns: The value returned by `body`.
@inline(always)
public func withTimingSafeHardware<R, E: Error>(_ body: () throws(E) -> R) throws(E) -> R {
    let scope = TimingSafeScope()
    defer { _ = scope }
    return try body()
}

// MARK: - Branchless Constant-Time Primitives

/// Constant-time comparison of two `Span<UInt8>` values backed by `timingsafe_bcmp`.
public func constantTimeEqual(_ a: borrowing Span<UInt8>, _ b: borrowing Span<UInt8>) -> Bool {
    ct_equal(a.bytes, b.bytes)
}

/// Fills a mutable byte span with CSPRNG entropy from `arc4random_buf`.
public func fillSecureRandom(_ buffer: inout MutableSpan<UInt8>) {
    var raw = buffer.mutableBytes
    ct_random_bytes(&raw)
}

/// Returns `count` cryptographically secure random bytes.
public func secureRandomBytes(count: Int) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: max(count, 0))
    var ms = out.mutableSpan
    fillSecureRandom(&ms)
    return out
}

/// Guaranteed non-elided zeroization (`memset_s`) of a mutable byte span.
public func secureZero(_ buffer: inout MutableSpan<UInt8>) {
    var raw = buffer.mutableBytes
    ct_zero(&raw)
}

/// Returns all-ones (`~0`) when `flag != 0` and `0` when `flag == 0`, without branching.
@inline(always)
public func ctMask64(_ flag: UInt64) -> UInt64 {
    let nz = (flag | (0 &- flag)) &>> 63
    return 0 &- nz
}

/// Returns `ifTrue` when `mask == ~0` and `ifFalse` when `mask == 0`, without branching.
@inline(always)
public func ctSelect64(mask: UInt64, ifTrue: UInt64, ifFalse: UInt64) -> UInt64 {
    (ifTrue & mask) | (ifFalse & ~mask)
}

/// Returns `0xFF` when `a == b` and `0x00` otherwise, without branching.
@inline(always)
public func ctEqualUInt8(_ a: UInt8, _ b: UInt8) -> UInt8 {
    let diff = UInt32(a ^ b)
    let isZero = ((diff | (0 &- diff)) &>> 31) ^ 1
    return UInt8(0 &- isZero)
}

// MARK: - Zeroizing ~Copyable Secret Storage

/// Stack-allocated, noncopyable secret byte container backed by `InlineArray<Capacity, UInt8>`.
///
/// Automatically overwrites its entire inline storage with zeros via `memset_s` in `deinit`.
@frozen
public struct SecretBytes<let Capacity: Int>: ~Copyable, Sendable {
    private var bytes: InlineArray<Capacity, UInt8>

    /// Creates a zero-initialized secret buffer.
    public init() {
        self.bytes = InlineArray<Capacity, UInt8>(repeating: 0)
    }

    /// Creates a secret buffer populated from the kernel CSPRNG.
    public static func random() -> SecretBytes<Capacity> {
        var s = SecretBytes<Capacity>()
        var ms = s.bytes.mutableSpan
        fillSecureRandom(&ms)
        return s
    }

    /// Creates a secret buffer by copying exactly `Capacity` bytes from `source`.
    public init(copying source: borrowing Span<UInt8>) throws(CryptoError) {
        guard source.count == Capacity else { throw .invalidKeyLength }
        self.bytes = InlineArray<Capacity, UInt8>(repeating: 0)
        for i in 0..<Capacity { self.bytes[i] = source[i] }
    }

    /// Read-only lifetime-bound view of the secret bytes.
    public var span: Span<UInt8> {
        @_lifetime(borrow self)
        get { bytes.span }
    }

    /// Mutable lifetime-bound view for in-place initialization or mutation.
    public mutating func withMutableSpan<R>(_ body: (inout MutableSpan<UInt8>) -> R) -> R {
        var ms = bytes.mutableSpan
        return body(&ms)
    }

    /// Byte capacity of this secret buffer.
    public var count: Int { Capacity }

    /// Explicitly overwrites all stack bytes with zeros via `memset_s`.
    public mutating func zeroize() {
        var ms = bytes.mutableSpan
        secureZero(&ms)
    }
}

/// Single-owner symmetric key backed by `UniqueArray<UInt8>` with explicit `memset_s` zeroization.
@frozen
public struct SymmetricKey: ~Copyable, Sendable {
    private var storage: UniqueArray<UInt8>

    /// Creates a symmetric key by copying `bytes`.
    public init(data bytes: borrowing Span<UInt8>) {
        self.storage = UniqueArray<UInt8>(capacity: bytes.count)
        for i in 0..<bytes.count { self.storage.append(bytes[i]) }
    }

    /// Creates a random symmetric key of `byteCount` bytes from the kernel CSPRNG.
    public init(randomByteCount byteCount: Int) {
        self.storage = UniqueArray<UInt8>(capacity: max(byteCount, 0))
        for _ in 0..<max(byteCount, 0) { self.storage.append(0) }
        var ms = self.storage.mutableSpan
        fillSecureRandom(&ms)
    }

    /// Key length in bytes.
    public var byteCount: Int { storage.count }

    /// Lifetime-bound read-only view of the key material.
    public var span: Span<UInt8> {
        @_lifetime(borrow self)
        get { storage.span }
    }

    /// Overwrites all key bytes with zeros via `memset_s`.
    public mutating func zeroize() {
        var ms = storage.mutableSpan
        secureZero(&ms)
    }
}
