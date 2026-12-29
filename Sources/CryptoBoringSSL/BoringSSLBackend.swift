// CryptoBoringSSL — Optional non-embedded bridge delegating to GitHub-sourced BoringSSL (`Crypto`).
// For pure Embedded Swift targets (zero Apple frameworks, zero unsafe), depend directly on `CryptoCore`.

@_exported import CryptoCore
import Crypto
import Foundation

/// Optional BoringSSL-backed helpers for non-embedded SwiftPM targets.
public enum BoringSSLBackend {
    /// Computes a SHA-256 digest via the GitHub-sourced `Crypto` / BoringSSL backend.
    public static func sha256(_ data: [UInt8]) -> [UInt8] {
        Array(Crypto.SHA256.hash(data: data))
    }

    /// Computes a SHA-384 digest via the GitHub-sourced `Crypto` / BoringSSL backend.
    public static func sha384(_ data: [UInt8]) -> [UInt8] {
        Array(Crypto.SHA384.hash(data: data))
    }

    /// Encrypts and authenticates plaintext with AES-GCM via the GitHub-sourced `Crypto` / BoringSSL backend.
    public static func aesGCMSeal(
        plaintext: [UInt8],
        key: [UInt8],
        nonce: [UInt8],
        aad: [UInt8] = []
    ) throws -> (ciphertext: [UInt8], tag: [UInt8]) {
        let symKey = Crypto.SymmetricKey(data: key)
        let gcmNonce = try Crypto.AES.GCM.Nonce(data: nonce)
        let box = try Crypto.AES.GCM.seal(plaintext, using: symKey, nonce: gcmNonce, authenticating: aad)
        return (Array(box.ciphertext), Array(box.tag))
    }

    /// Verifies and decrypts AES-GCM ciphertext via the GitHub-sourced `Crypto` / BoringSSL backend.
    public static func aesGCMOpen(
        ciphertext: [UInt8],
        tag: [UInt8],
        key: [UInt8],
        nonce: [UInt8],
        aad: [UInt8] = []
    ) throws -> [UInt8] {
        let symKey = Crypto.SymmetricKey(data: key)
        let gcmNonce = try Crypto.AES.GCM.Nonce(data: nonce)
        let box = try Crypto.AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: ciphertext, tag: tag)
        return Array(try Crypto.AES.GCM.open(box, using: symKey, authenticating: aad))
    }
}
