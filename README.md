# swift-cryptography

Hashes, encryption, signatures, key exchange and certificates for Swift, without a framework of the system. It is strictly memory-safe and works in Embedded Swift.

```swift
import CryptoCore

let key = SymmetricKey(size: .bits256)
let box = try AES.GCM.seal(message.span, using: key)
let back = try AES.GCM.open(box, using: key)          // throws if a single bit is different

let mine = Curve25519.KeyAgreement.PrivateKey()
let secret = try mine.sharedSecretFromKeyAgreement(with: theirs)
```

```swift
import CryptoX509

let store = X509TrustStore(pemBytes: rootCertificates.span)
switch store.evaluate(chain, policy: .tlsServer(hostname: "example.com", evaluationTime: now)) {
case .trusted: talk()
case .untrusted(let reason): stop(reason)
}
```

| Module | What it has |
| --- | --- |
| `CryptoCore` | SHA-2, SHA-3, HMAC, HKDF; AES-GCM and ChaCha20-Poly1305; X25519, P-256, P-384, ML-KEM-768 and X25519MLKEM768; Ed25519, and checking ECDSA and RSA signatures. SHA-1 is under `Insecure`, for protocols that want it |
| `CryptoX509` | Certificates, chains, and whom to trust |
| `ASN1` | Reading and writing DER, object identifiers, times, Base64 and PEM |
| `NetTypes` | IPv4 and IPv6 addresses and ports |

## What you can count on

- **It is right.** Some 50,000 random messages, keys and signatures gave the same results as Apple's CryptoKit, in both directions, and every one that was changed in one bit was refused. The tests have the vectors of the standards.
- **Keys don't stay behind.** They have one owner, and their memory is overwritten when that is gone.
- **Time says nothing about keys**, with the CPU's own mode for it. The exception is the key exchange with P-384: use its keys once, as TLS does.
- **Certificates are refused when in doubt**: if they have something critical that isn't known here, limit the names an authority may sign for, are meant for something else than servers, or have a name only where it is for people. RSA keys need 2,048 bits.

It doesn't ask anybody whether a certificate was revoked. And nobody from outside has looked at it yet: for what a lot depends on, take the system's.

## Speed

One core of an M4 Pro, with 16 KB at a time:

| | here | CryptoKit |
| --- | ---: | ---: |
| AES-256-GCM | 3.3 GB/s | 5.9 GB/s |
| ChaCha20-Poly1305 | 1.6 GB/s | 1.0 GB/s |
| SHA-256 | 3.4 GB/s | 3.3 GB/s |
| SHA-512 | 1.9 GB/s | 1.9 GB/s |
| X25519 | 18 µs | 20 µs |
| Checking Ed25519 | 34 µs | 44 µs |
| Checking P-256 | 218 µs | 77 µs |
| ML-KEM-768, encapsulating | 94 µs | 11 µs |

## Add it

```swift
.package(url: "https://github.com/414141x0/swift-cryptography.git", .upToNextMinor(from: "0.1.1"))
```

Needs Swift 6.4 and macOS, iOS, tvOS or visionOS 27. `swift test` checks the certificates, `swift run CryptoCoreTests` everything else, and `Tools/audit.sh` the same as Embedded Swift. It stands on [swift-simd](https://github.com/414141x0/swift-simd).

## Licence

MIT, see [LICENSE](LICENSE).
