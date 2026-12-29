// CryptoAPI.swift — Progressive-disclosure high-level cryptographic API namespaces
// (`SymmetricKeySize`, `AES.GCM`, `ChaChaPoly`) built directly on `CryptoCore`'s constant-time,
// DIT-protected Embedded Swift primitives (zero unsafe, zero heap overhead for nonces/tags).

// MARK: - SymmetricKeySize

/// Standard symmetric key bit-widths for `SymmetricKey` generation.
@frozen
public struct SymmetricKeySize: Equatable, Hashable, Sendable {
    public let bitCount: Int
    public var byteCount: Int { bitCount / 8 }

    public init(bitCount: Int) {
        precondition(bitCount > 0 && (bitCount & 7) == 0, "Key size must be a positive multiple of 8 bits")
        self.bitCount = bitCount
    }

    public static let bits128 = SymmetricKeySize(bitCount: 128)
    public static let bits192 = SymmetricKeySize(bitCount: 192)
    public static let bits256 = SymmetricKeySize(bitCount: 256)
}

extension SymmetricKey {
    /// Creates a random symmetric key of `size` from the kernel CSPRNG.
    public init(size: SymmetricKeySize) {
        self.init(randomByteCount: size.byteCount)
    }
}

// MARK: - AES.GCM

/// High-level AES namespace providing authenticated encryption via ``AES/GCM``.
public enum AES {
    /// Authenticated encryption using AES-128-GCM or AES-256-GCM (NIST SP 800-38D).
    public enum GCM {
        /// 96-bit (12-byte) GCM nonce stored inline on the stack.
        @frozen
        public struct Nonce: Equatable, Sendable {
            public var bytes: InlineArray<12, UInt8>

            /// Generates a fresh 96-bit random nonce from the kernel CSPRNG.
            public init() {
                var buf = InlineArray<12, UInt8>(repeating: 0)
                var ms = buf.mutableSpan
                fillSecureRandom(&ms)
                self.bytes = buf
            }

            /// Creates a nonce from exactly 12 bytes.
            public init(data: borrowing Span<UInt8>) throws(CryptoError) {
                guard data.count == AESGCM.nonceByteCount else { throw .invalidNonceLength }
                var buf = InlineArray<12, UInt8>(repeating: 0)
                for i in 0..<12 { buf[i] = data[i] }
                self.bytes = buf
            }

            public var span: Span<UInt8> {
                @_lifetime(borrow self)
                get { bytes.span }
            }

            public static func == (lhs: Self, rhs: Self) -> Bool {
                constantTimeEqual(lhs.bytes.span, rhs.bytes.span)
            }
        }

        /// Authenticated AES-GCM output containing nonce, ciphertext, and 16-byte tag.
        public struct SealedBox: Sendable {
            public let nonce: Nonce
            public let ciphertext: [UInt8]
            public let tag: InlineArray<16, UInt8>

            public init(nonce: Nonce, ciphertext: [UInt8], tag: InlineArray<16, UInt8>) {
                self.nonce = nonce
                self.ciphertext = ciphertext
                self.tag = tag
            }
        }

        /// Encrypts and authenticates `message` under `key` with optional associated data.
        public static func seal(
            _ message: borrowing Span<UInt8>,
            using key: borrowing SymmetricKey,
            nonce: Nonce = Nonce(),
            authenticating aad: borrowing Span<UInt8>
        ) throws(CryptoError) -> SealedBox {
            let result = try AESGCM.seal(plaintext: message, using: key.span, nonce: nonce.span, authenticating: aad)
            return SealedBox(nonce: nonce, ciphertext: result.ciphertext, tag: result.tag)
        }

        /// Encrypts and authenticates `message` with empty associated data.
        public static func seal(
            _ message: borrowing Span<UInt8>,
            using key: borrowing SymmetricKey,
            nonce: Nonce = Nonce()
        ) throws(CryptoError) -> SealedBox {
            let empty = InlineArray<0, UInt8>(repeating: 0)
            return try seal(message, using: key, nonce: nonce, authenticating: empty.span)
        }

        /// Verifies the authentication tag in constant time and decrypts `sealedBox`.
        public static func open(
            _ sealedBox: borrowing SealedBox,
            using key: borrowing SymmetricKey,
            authenticating aad: borrowing Span<UInt8>
        ) throws(CryptoError) -> [UInt8] {
            try AESGCM.open(
                ciphertext: sealedBox.ciphertext.span,
                tag: sealedBox.tag.span,
                using: key.span,
                nonce: sealedBox.nonce.span,
                authenticating: aad
            )
        }

        /// Verifies and decrypts `sealedBox` with empty associated data.
        public static func open(
            _ sealedBox: borrowing SealedBox,
            using key: borrowing SymmetricKey
        ) throws(CryptoError) -> [UInt8] {
            let empty = InlineArray<0, UInt8>(repeating: 0)
            return try open(sealedBox, using: key, authenticating: empty.span)
        }
    }
}

// MARK: - ChaChaPoly

/// High-level RFC 8439 ChaCha20-Poly1305 authenticated encryption namespace.
public enum ChaChaPoly {
    /// 96-bit (12-byte) ChaCha20-Poly1305 nonce stored inline on the stack.
    @frozen
    public struct Nonce: Equatable, Sendable {
        public var bytes: InlineArray<12, UInt8>

        /// Generates a fresh 96-bit random nonce from the kernel CSPRNG.
        public init() {
            var buf = InlineArray<12, UInt8>(repeating: 0)
            var ms = buf.mutableSpan
            fillSecureRandom(&ms)
            self.bytes = buf
        }

        /// Creates a nonce from exactly 12 bytes.
        public init(data: borrowing Span<UInt8>) throws(CryptoError) {
            guard data.count == ChaCha20Poly1305.nonceByteCount else { throw .invalidNonceLength }
            var buf = InlineArray<12, UInt8>(repeating: 0)
            for i in 0..<12 { buf[i] = data[i] }
            self.bytes = buf
        }

        public var span: Span<UInt8> {
            @_lifetime(borrow self)
            get { bytes.span }
        }

        public static func == (lhs: Self, rhs: Self) -> Bool {
            constantTimeEqual(lhs.bytes.span, rhs.bytes.span)
        }
    }

    /// Authenticated ChaCha20-Poly1305 output containing nonce, ciphertext, and 16-byte tag.
    public struct SealedBox: Sendable {
        public let nonce: Nonce
        public let ciphertext: [UInt8]
        public let tag: InlineArray<16, UInt8>

        public init(nonce: Nonce, ciphertext: [UInt8], tag: InlineArray<16, UInt8>) {
            self.nonce = nonce
            self.ciphertext = ciphertext
            self.tag = tag
        }
    }

    /// Encrypts and authenticates `message` under `key` with optional associated data.
    public static func seal(
        _ message: borrowing Span<UInt8>,
        using key: borrowing SymmetricKey,
        nonce: Nonce = Nonce(),
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) -> SealedBox {
        let result = try ChaCha20Poly1305.seal(plaintext: message, using: key.span, nonce: nonce.span, authenticating: aad)
        return SealedBox(nonce: nonce, ciphertext: result.ciphertext, tag: result.tag)
    }

    /// Encrypts and authenticates `message` with empty associated data.
    public static func seal(
        _ message: borrowing Span<UInt8>,
        using key: borrowing SymmetricKey,
        nonce: Nonce = Nonce()
    ) throws(CryptoError) -> SealedBox {
        let empty = InlineArray<0, UInt8>(repeating: 0)
        return try seal(message, using: key, nonce: nonce, authenticating: empty.span)
    }

    /// Verifies the authentication tag in constant time and decrypts `sealedBox`.
    public static func open(
        _ sealedBox: borrowing SealedBox,
        using key: borrowing SymmetricKey,
        authenticating aad: borrowing Span<UInt8>
    ) throws(CryptoError) -> [UInt8] {
        try ChaCha20Poly1305.open(
            ciphertext: sealedBox.ciphertext.span,
            tag: sealedBox.tag.span,
            using: key.span,
            nonce: sealedBox.nonce.span,
            authenticating: aad
        )
    }

    /// Verifies and decrypts `sealedBox` with empty associated data.
    public static func open(
        _ sealedBox: borrowing SealedBox,
        using key: borrowing SymmetricKey
    ) throws(CryptoError) -> [UInt8] {
        let empty = InlineArray<0, UInt8>(repeating: 0)
        return try open(sealedBox, using: key, authenticating: empty.span)
    }
}
