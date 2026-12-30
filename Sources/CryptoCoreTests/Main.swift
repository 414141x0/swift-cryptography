// CryptoCoreTests/Main.swift — Official NIST / IETF RFC cryptographic + NetTypes + ASN1 + X.509 PKI verifier in pure Embedded Swift.

import ASN1
import CryptoCore
import CryptoX509
import NetTypes

private func fail(_ msg: String) -> Never {
    print("FAIL: \(msg)")
    preconditionFailure(msg)
}

private func expect(_ cond: Bool, _ msg: String) {
    if !cond { fail(msg) }
}

private func expectHex(_ actual: borrowing Span<UInt8>, _ expectedHex: String, _ label: String) {
    let expected = decodeHex(expectedHex)
    if !constantTimeEqual(actual, expected.span) {
        fail("\(label): digest/output mismatch")
    }
}

// MARK: - Minimal DER & Base64 Builders for Synthetic X.509 v3 Policy Tests

private func derTLV(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
    var out: [UInt8] = [tag]
    let n = content.count
    if n < 0x80 {
        out.append(UInt8(n))
    } else if n < 0x100 {
        out.append(0x81)
        out.append(UInt8(n))
    } else {
        out.append(0x82)
        out.append(UInt8((n >> 8) & 0xFF))
        out.append(UInt8(n & 0xFF))
    }
    for b in content { out.append(b) }
    return out
}

private func encodeBase64(_ bytes: borrowing Span<UInt8>) -> [UInt8] {
    let table: InlineArray<64, UInt8> = [
        0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50,
        0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76,
        0x77, 0x78, 0x79, 0x7A, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x2B, 0x2F,
    ]
    var out: [UInt8] = []
    out.reserveCapacity(((bytes.count &+ 2) / 3) * 4)
    var i = 0
    while i < bytes.count {
        let b0 = UInt32(bytes[i])
        let b1 = (i &+ 1 < bytes.count) ? UInt32(bytes[i &+ 1]) : 0
        let b2 = (i &+ 2 < bytes.count) ? UInt32(bytes[i &+ 2]) : 0
        let triple = (b0 << 16) | (b1 << 8) | b2
        out.append(table[Int((triple >> 18) & 0x3F)])
        out.append(table[Int((triple >> 12) & 0x3F)])
        out.append((i &+ 1 < bytes.count) ? table[Int((triple >> 6) & 0x3F)] : 0x3D)
        out.append((i &+ 2 < bytes.count) ? table[Int(triple & 0x3F)] : 0x3D)
        i &+= 3
    }
    return out
}

private func asciiBytes(_ s: String) -> [UInt8] {
    let sp = s.utf8Span.span
    return [UInt8](capacity: sp.count) { out in
        for i in 0..<sp.count { out.append(sp[i]) }
    }
}

/// Builds a structurally valid X.509 v3 DER certificate with Ed25519 SPKI, Validity, BasicConstraints, and SAN.
private func makeSyntheticX509v3Cert(
    cn: String,
    sanDNS: String,
    notBeforeTag: UInt8,
    notBeforeASCII: String,
    notAfterTag: UInt8,
    notAfterASCII: String,
    isCA: Bool,
    pathLen: Int?
) -> [UInt8] {
    // Version [0] EXPLICIT INTEGER 2 (v3)
    let version = derTLV(0xA0, derTLV(0x02, [0x02]))
    let serial = derTLV(0x02, [0x01])
    // Signature alg: Ed25519 (1.3.101.112 -> 2B 65 70)
    let edAlg = derTLV(0x30, derTLV(0x06, [0x2B, 0x65, 0x70]))
    // Name: SEQUENCE { SET { SEQUENCE { OID CN (55 04 03), UTF8String cn } } }
    let cnAtv = derTLV(0x30, derTLV(0x06, [0x55, 0x04, 0x03]) + derTLV(0x0C, asciiBytes(cn)))
    let name = derTLV(0x30, derTLV(0x31, cnAtv))
    // Validity
    let validity = derTLV(0x30, derTLV(notBeforeTag, asciiBytes(notBeforeASCII)) + derTLV(notAfterTag, asciiBytes(notAfterASCII)))
    // SPKI: Ed25519 key (RFC 8032 vector 1 pubkey)
    let pubKey = decodeHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    let spki = derTLV(0x30, edAlg + derTLV(0x03, [0x00] + pubKey))

    // Extensions [3] EXPLICIT SEQUENCE { BasicConstraints, SubjectAltName }
    var bcInner: [UInt8] = []
    if isCA { bcInner += derTLV(0x01, [0xFF]) }
    if let p = pathLen { bcInner += derTLV(0x02, [UInt8(p)]) }
    let bcExt = derTLV(0x30, derTLV(0x06, [0x55, 0x1D, 0x13]) + derTLV(0x01, [0xFF]) + derTLV(0x04, derTLV(0x30, bcInner)))
    let sanExt = derTLV(0x30, derTLV(0x06, [0x55, 0x1D, 0x11]) + derTLV(0x04, derTLV(0x30, derTLV(0x82, asciiBytes(sanDNS)))))
    let exts = derTLV(0xA3, derTLV(0x30, bcExt + sanExt))

    let tbs = derTLV(0x30, version + serial + edAlg + name + validity + name + spki + exts)
    let dummySig = [UInt8](repeating: 0xAB, count: 64)
    return derTLV(0x30, tbs + edAlg + derTLV(0x03, [0x00] + dummySig))
}

@main struct CryptoCoreTestRunner {
    static func main() {
        // 1. NIST FIPS 180-4 SHA-256, SHA-384, SHA-512 & RFC 3174/6455 Insecure.SHA1
        let abc = "abc"
        let sha256Abc = SHA256.hash(data: abc.utf8Span.span)
        expectHex(sha256Abc.span, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256('abc')")

        let sha1Empty = Insecure.SHA1.hash(data: "".utf8Span.span)
        expectHex(sha1Empty.span, "da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA-1('')")
        let sha1Abc = Insecure.SHA1.hash(data: abc.utf8Span.span)
        expectHex(sha1Abc.span, "a9993e364706816aba3e25717850c26c9cd0d89d", "SHA-1('abc')")
        let wsHandshake = "dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        let wsAcceptDigest = Insecure.SHA1.hash(data: wsHandshake.utf8Span.span)
        let wsAcceptB64 = String(decoding: SIMDBase64.encode(wsAcceptDigest.span), as: UTF8.self)
        expect(wsAcceptB64 == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "RFC 6455 §1.3 Sec-WebSocket-Accept vector")

        let twoBlock = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        let sha256Two = SHA256.hash(data: twoBlock.utf8Span.span)
        expectHex(sha256Two.span, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "SHA-256(two-block)")

        let sha384Abc = SHA384.hash(data: abc.utf8Span.span)
        expectHex(sha384Abc.span, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", "SHA-384('abc')")

        let sha512Abc = SHA512.hash(data: abc.utf8Span.span)
        expectHex(sha512Abc.span, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", "SHA-512('abc')")
        print("PASS: FIPS 180-4 SHA-256 / SHA-384 / SHA-512")

        // 2. RFC 4231 HMAC-SHA256 & HMAC-SHA384 (Test Case 2)
        let jefe = "Jefe"
        let msg = "what do ya want for nothing?"
        let hmac256 = HMAC<SHA256>.authenticationCode(for: msg.utf8Span.span, using: jefe.utf8Span.span)
        expectHex(hmac256.span, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", "RFC 4231 HMAC-SHA256")
        let hmac384 = HMAC<SHA384>.authenticationCode(for: msg.utf8Span.span, using: jefe.utf8Span.span)
        expectHex(hmac384.span, "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649", "RFC 4231 HMAC-SHA384")
        print("PASS: RFC 4231 HMAC-SHA256 / HMAC-SHA384")

        // 3. RFC 5869 HKDF-SHA256 (Test Case 1)
        let ikm = decodeHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
        let salt = decodeHex("000102030405060708090a0b0c")
        let info = decodeHex("f0f1f2f3f4f5f6f7f8f9")
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: ikm.span, salt: salt.span)
        expectHex(prk.span, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", "RFC 5869 HKDF-Extract")
        var okm = [UInt8](repeating: 0, count: 42)
        var okmMS = okm.mutableSpan
        HKDF<SHA256>.expand(pseudoRandomKey: prk.span, info: info.span, into: &okmMS)
        expectHex(okm.span, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", "RFC 5869 HKDF-Expand")
        print("PASS: RFC 5869 HKDF-SHA256")

        // 4. RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD (4-Block Interleaved NEON SIMD4<UInt32>)
        let ccKey = decodeHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        let ccNonce = decodeHex("070000004041424344454647")
        let ccAAD = decodeHex("50515253c0c1c2c3c4c5c6c7")
        let ccPT = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        guard let sealed = try? ChaCha20Poly1305.seal(plaintext: ccPT.utf8Span.span, using: ccKey.span, nonce: ccNonce.span, authenticating: ccAAD.span) else {
            fail("ChaCha20Poly1305.seal failed")
        }
        expectHex(sealed.ciphertext.span,
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
            "RFC 8439 ChaCha20-Poly1305 ciphertext")
        expectHex(sealed.tag.span, "1ae10b594f09e26a7e902ecbd0600691", "RFC 8439 ChaCha20-Poly1305 tag")
        guard let opened = try? ChaCha20Poly1305.open(ciphertext: sealed.ciphertext.span, tag: sealed.tag.span, using: ccKey.span, nonce: ccNonce.span, authenticating: ccAAD.span) else {
            fail("ChaCha20Poly1305.open failed")
        }
        expect(constantTimeEqual(opened.span, ccPT.utf8Span.span), "ChaCha20Poly1305 roundtrip")
        var badTag = sealed.tag
        badTag[0] ^= 0x01
        let rejected = (try? ChaCha20Poly1305.open(ciphertext: sealed.ciphertext.span, tag: badTag.span, using: ccKey.span, nonce: ccNonce.span, authenticating: ccAAD.span)) == nil
        expect(rejected, "ChaCha20Poly1305 tamper rejection")

        // Multi-block (1073 bytes -> exercises 4×256B interleaved NEON + 64B tail + partial tail)
        var bigPT = [UInt8](repeating: 0, count: 1073)
        for i in 0..<bigPT.count { bigPT[i] = UInt8((i &* 31 &+ 17) & 0xFF) }
        let symKey256 = SymmetricKey(size: .bits256)
        guard let ccBox = try? ChaChaPoly.seal(bigPT.span, using: symKey256, authenticating: ccAAD.span),
              let ccRoundtrip = try? ChaChaPoly.open(ccBox, using: symKey256, authenticating: ccAAD.span)
        else { fail("ChaChaPoly 1073-byte 4-block NEON roundtrip failed") }
        expect(constantTimeEqual(ccRoundtrip.span, bigPT.span), "ChaChaPoly 4-block NEON roundtrip mismatch")
        // Verify 4-block interleaved ChaCha20 keystream matches single-block ChaCha20 byte-for-byte!
        let zeros512 = [UInt8](repeating: 0, count: 512)
        guard let ks512 = try? ChaCha20Poly1305.seal(plaintext: zeros512.span, using: ccKey.span, nonce: ccNonce.span, authenticating: ccAAD.span) else {
            fail("ChaCha20 512B keystream failed")
        }
        // Check first 114 bytes match RFC 8439 §2.8.2 keystream (ciphertext ^ plaintext)
        for i in 0..<sealed.ciphertext.count {
            let expectedKS = sealed.ciphertext[i] ^ ccPT.utf8Span.span[i]
            expect(ks512.ciphertext[i] == expectedKS, "4-block ChaCha20 keystream matches RFC 8439 single-block at byte \(i)")
        }
        print("PASS: RFC 8439 4-Block Interleaved NEON ChaCha20-Poly1305 & ChaChaPoly")

        // 5. NIST SP 800-38D 16-Lane NEON Zero-Table AES-128-GCM & AES-256-GCM
        let aes128Key = decodeHex("feffe9928665731c6d6a8f9467308308")
        let aes128IV = decodeHex("cafebabefacedbaddecaf888")
        let aes128PT = decodeHex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
        let aes128AAD = decodeHex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        guard let gcm128 = try? AESGCM.seal(plaintext: aes128PT.span, using: aes128Key.span, nonce: aes128IV.span, authenticating: aes128AAD.span) else {
            fail("AES-128-GCM seal failed")
        }
        expectHex(gcm128.ciphertext.span, "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091", "NIST AES-128-GCM ciphertext")
        expectHex(gcm128.tag.span, "5bc94fbc3221a5db94fae95ae7121a47", "NIST AES-128-GCM tag")
        guard let gcm128PT = try? AESGCM.open(ciphertext: gcm128.ciphertext.span, tag: gcm128.tag.span, using: aes128Key.span, nonce: aes128IV.span, authenticating: aes128AAD.span) else {
            fail("AES-128-GCM open failed")
        }
        expect(constantTimeEqual(gcm128PT.span, aes128PT.span), "AES-128-GCM roundtrip")

        let aes256Key = decodeHex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
        guard let gcm256 = try? AESGCM.seal(plaintext: aes128PT.span, using: aes256Key.span, nonce: aes128IV.span, authenticating: aes128AAD.span) else {
            fail("AES-256-GCM seal failed")
        }
        expectHex(gcm256.ciphertext.span, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662", "NIST AES-256-GCM ciphertext")
        expectHex(gcm256.tag.span, "76fc6ece0f4e1768cddf8853bb2d551b", "NIST AES-256-GCM tag")

        let symKey128 = SymmetricKey(size: .bits128)
        guard let aesBox = try? AES.GCM.seal(bigPT.span, using: symKey128),
              let aesRoundtrip = try? AES.GCM.open(aesBox, using: symKey128)
        else { fail("AES.GCM 1073-byte roundtrip failed") }
        expect(constantTimeEqual(aesRoundtrip.span, bigPT.span), "AES.GCM 1073-byte roundtrip mismatch")
        print("PASS: NIST SP 800-38D 16-Lane NEON Zero-Table AES-128-GCM / AES-256-GCM & AES.GCM")

        // 6. RFC 7748 §6.1 X25519 (Alice/Bob + HKDF key derivation + 1,000-iteration ladder test!)
        let alicePrivBytes = decodeHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        let bobPrivBytes = decodeHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        do {
            let alicePriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: alicePrivBytes.span)
            let bobPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bobPrivBytes.span)
            let alicePub = alicePriv.publicKey
            let bobPub = bobPriv.publicKey
            expectHex(alicePub.span, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", "RFC 7748 Alice public key")
            expectHex(bobPub.span, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", "RFC 7748 Bob public key")
            let ss1 = try alicePriv.sharedSecretFromKeyAgreement(with: bobPub)
            let ss2 = try bobPriv.sharedSecretFromKeyAgreement(with: alicePub)
            expectHex(ss1.span, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", "RFC 7748 Alice shared secret")
            expect(constantTimeEqual(ss1.span, ss2.span), "RFC 7748 Alice == Bob shared secret")
            let derived1 = ss1.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt.span, sharedInfo: info.span, outputByteCount: 32)
            let derived2 = ss2.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt.span, sharedInfo: info.span, outputByteCount: 32)
            expect(constantTimeEqual(derived1.span, derived2.span), "SharedSecret.hkdfDerivedSymmetricKey agreement")
        } catch {
            fail("X25519 key agreement failed")
        }

        var kIter = InlineArray<32, UInt8>(repeating: 0); kIter[0] = 9
        var uIter = InlineArray<32, UInt8>(repeating: 0); uIter[0] = 9
        for _ in 0..<1000 {
            let next = Curve25519.KeyAgreement.scalarMult(scalar: kIter.span, uCoord: uIter.span)
            uIter = kIter
            kIter = next
        }
        expectHex(kIter.span, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", "RFC 7748 X25519 1,000-iteration test")
        print("PASS: RFC 7748 Constant-Time X25519 (incl. 1,000-iter ladder)")

        // 7. RFC 8032 §7.1 Ed25519 Signing & Verification (Test Vector 1 & 2)
        let edSeed1 = decodeHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        let edPub1 = decodeHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        let edSig1 = decodeHex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        let empty: [UInt8] = []
        expect(Ed25519.verify(signature: edSig1.span, message: empty.span, publicKey: edPub1.span), "RFC 8032 Ed25519 verify vector 1")
        do {
            let sk1 = try Ed25519.Signing.PrivateKey(rawRepresentation: edSeed1.span)
            expect(constantTimeEqual(sk1.publicKey.span, edPub1.span), "RFC 8032 Ed25519 vector 1 pubkey derivation")
            let s1 = sk1.signature(for: empty.span)
            expect(constantTimeEqual(s1.span, edSig1.span), "RFC 8032 Ed25519 vector 1 sign")
            expect(sk1.publicKey.isValidSignature(s1.span, for: empty.span), "Ed25519 vector 1 verify")
        } catch {
            fail("Ed25519 vector 1 signing failed")
        }

        let edSeed2 = decodeHex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        let edPub2 = decodeHex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        let edSig2 = decodeHex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        let msg2: [UInt8] = [0x72]
        expect(Ed25519.verify(signature: edSig2.span, message: msg2.span, publicKey: edPub2.span), "RFC 8032 Ed25519 verify vector 2")
        do {
            let sk2 = try Ed25519.Signing.PrivateKey(rawRepresentation: edSeed2.span)
            expect(constantTimeEqual(sk2.publicKey.span, edPub2.span), "RFC 8032 Ed25519 vector 2 pubkey derivation")
            let s2 = sk2.signature(for: msg2.span)
            expect(constantTimeEqual(s2.span, edSig2.span), "RFC 8032 Ed25519 vector 2 sign")
        } catch {
            fail("Ed25519 vector 2 signing failed")
        }
        var badEdSig = edSig2
        badEdSig[0] ^= 0x80
        expect(!Ed25519.verify(signature: badEdSig.span, message: msg2.span, publicKey: edPub2.span), "Ed25519 tamper rejection")
        print("PASS: RFC 8032 Constant-Time Ed25519 Signing & Verification")

        // 8. FIPS 186-4 ECDSA P-256 Verification (RFC 6979 A.2.5 "sample" vector)
        let p256Pub = decodeHex("0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
        let p256Sig = decodeHex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
        let p256Msg = "sample"
        let p256Digest = SHA256.hash(data: p256Msg.utf8Span.span)
        expect(P256.verifyRaw(signature64: p256Sig.span, digest: p256Digest.span, publicKeySEC1: p256Pub.span), "RFC 6979 P-256 ECDSA verify")
        var badP256Sig = p256Sig
        badP256Sig[10] ^= 0x01
        expect(!P256.verifyRaw(signature64: badP256Sig.span, digest: p256Digest.span, publicKeySEC1: p256Pub.span), "P-256 ECDSA tamper rejection")
        print("PASS: FIPS 186-4 / RFC 6979 ECDSA P-256 Verification")

        // 9. NIST P-256 & P-384 Constant-Time ECDHE Key Agreement (auto-wiped on deinit)
        do {
            let p256A = P256.KeyAgreement.PrivateKey()
            let p256B = P256.KeyAgreement.PrivateKey()
            let p256SA = try! p256A.sharedSecret(withPeerSEC1: p256B.publicKeySEC1.span)
            let p256SB = try! p256B.sharedSecret(withPeerSEC1: p256A.publicKeySEC1.span)
            expect(constantTimeEqual(p256SA.span, p256SB.span), "P-256 ECDHE shared secret agreement")

            let p384A = P384.KeyAgreement.PrivateKey()
            let p384B = P384.KeyAgreement.PrivateKey()
            let p384SA = try! p384A.sharedSecret(withPeerSEC1: p384B.publicKeySEC1.span)
            let p384SB = try! p384B.sharedSecret(withPeerSEC1: p384A.publicKeySEC1.span)
            expect(constantTimeEqual(p384SA.span, p384SB.span), "P-384 ECDHE shared secret agreement")
        }
        print("PASS: NIST P-256 & P-384 Constant-Time ECDHE Key Agreement")

        // 9b. FIPS 202 SHA3-256/512 + FIPS 203 ML-KEM-768 & X25519MLKEM768 Post-Quantum Hybrid KEM
        let sha3_256Abc = KeccakSponge.sha3_256(abc.utf8Span.span)
        expectHex(sha3_256Abc.span, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", "FIPS 202 SHA3-256('abc')")
        let sha3_512Abc = KeccakSponge.sha3_512(abc.utf8Span.span)
        expectHex(sha3_512Abc.span, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0", "FIPS 202 SHA3-512('abc')")
        do {
            let kemPriv = MLKEM768.PrivateKey()
            let kemRes = try MLKEM768.encapsulate(publicKey: kemPriv.publicKey)
            expect(kemRes.ciphertext.count == MLKEM768.ciphertextByteCount, "ML-KEM-768 ciphertext size 1088")
            let ssDec = try kemPriv.decapsulate(kemRes.ciphertext.span)
            expect(constantTimeEqual(kemRes.sharedSecret.span, ssDec.span), "ML-KEM-768 shared secret agreement")
            // Tamper ciphertext -> constant-time FO implicit rejection must produce a DIFFERENT secret (not crash or match!)
            var badCT = kemRes.ciphertext
            badCT[17] ^= 0x01
            let ssRej = try kemPriv.decapsulate(badCT.span)
            expect(!constantTimeEqual(kemRes.sharedSecret.span, ssRej.span), "ML-KEM-768 FO implicit rejection")

            let hybridClient = X25519MLKEM768.ClientPrivateKey()
            let clientShare = hybridClient.clientKeyShare
            expect(clientShare.count == X25519MLKEM768.clientKeyShareByteCount, "X25519MLKEM768 client share 1216 B")
            let hybridRes = try X25519MLKEM768.encapsulate(clientKeyShare: clientShare.span)
            expect(hybridRes.serverKeyShare.count == X25519MLKEM768.serverKeyShareByteCount, "X25519MLKEM768 server share 1120 B")
            let clientSS = try hybridClient.sharedSecret(serverKeyShare: hybridRes.serverKeyShare.span)
            expect(clientSS.byteCount == 64 && constantTimeEqual(clientSS.span, hybridRes.sharedSecret.span), "X25519MLKEM768 64B hybrid shared secret")
        } catch {
            fail("ML-KEM-768 / X25519MLKEM768 failed")
        }
        print("PASS: FIPS 202 SHA-3 & FIPS 203 ML-KEM-768 / X25519MLKEM768 Hybrid Post-Quantum KEM")

        // 10. NetTypes: IPv4Address, IPv6Address (RFC 4291 / 5952), IPAddress, Port
        expect(IPv4Address("192.168.1.1")?.numericValue == 0xC0A80101, "IPv4 parse + numericValue")
        expect(IPv4Address("192.168.01.1") == nil, "IPv4 rejects leading zero")
        expect(IPv4Address.loopback.description == "127.0.0.1", "IPv4 loopback description")
        expect(IPv6Address("2001:0db8:0000:0000:0000:0000:0000:0001")?.description == "2001:db8::1", "IPv6 RFC 5952 canonical description")
        expect(IPv6Address("::ffff:192.0.2.1")?.ipv4Mapped == IPv4Address(192, 0, 2, 1), "IPv6 IPv4-mapped parse")
        expect(Port("443") == .https && Port("080") == nil, "Port canonical parse")
        print("PASS: NetTypes IPv4Address, IPv6Address (RFC 4291/5952), IPAddress & Port")

        // 11. ASN1: Bidirectional DERWriter + DERCursor + OID + SET OF + Depth Guard + SIMDBase64 + PEMDocument
        let indefLen: [UInt8] = [0x80]
        let nonMinimalLen: [UInt8] = [0x81, 0x20]
        let leadingZeroLen: [UInt8] = [0x82, 0x00, 0x80]
        let validLongLen: [UInt8] = [0x81, 0x80]
        expect(parseStrictDERLength(indefLen.span, at: 0) == nil, "DER rejects indefinite length")
        expect(parseStrictDERLength(nonMinimalLen.span, at: 0) == nil, "DER rejects non-minimal long length")
        expect(parseStrictDERLength(leadingZeroLen.span, at: 0) == nil, "DER rejects leading zero length")
        expect(parseStrictDERLength(validLongLen.span, at: 0)?.length == 128, "DER accepts canonical 128")

        // OID encode/decode roundtrip + canonical SET OF sorting + OutputSpan drain
        do {
            let rsaOID = try ASN1ObjectIdentifier(components: [1, 2, 840, 113549, 1, 1, 1])
            expect(rsaOID.components == [1, 2, 840, 113549, 1, 1, 1], "ASN1ObjectIdentifier roundtrip")
            let tEpoch: Int64 = 1735689600 // 2025-01-01T00:00:00Z
            let (tid, tAscii) = ASN1Time.encodeRFC5280(epochSeconds: tEpoch)
            expect(ASN1Time.parseEpochSeconds(tag: tid.shortWireByte ?? 0, value: tAscii.span) == tEpoch, "ASN1Time roundtrip")

            var w = DERWriter()
            w.writeConstructed(identifier: .sequence) { seq in
                seq.writeInteger(42)
                seq.writeBoolean(true)
                seq.writeObjectIdentifier(rsaOID)
                seq.writeSetOf(elements: [[0x02, 0x01, 0x09], [0x02, 0x01, 0x02], [0x02, 0x01, 0x05]])
                seq.writeTime(epochSeconds: tEpoch)
            }
            let derOut = [UInt8](capacity: w.count) { out in
                _ = try! w.write(into: &out)
            }
            var cur = DERCursor(derOut.span)
            var seqCur = try cur.enter(.sequence)
            expect((try seqCur.expect(.integer)).value[0] == 42, "DERWriter/DERCursor INTEGER")
            expect((try seqCur.expect(.boolean)).value[0] == 0xFF, "DERWriter/DERCursor BOOLEAN")
            _ = try seqCur.expect(.objectIdentifier)
            var setCur = try seqCur.enterSetOf(enforceCanonicalOrder: true)
            expect((try setCur.expect(.integer)).value[0] == 2, "DERWriter auto-sorted SET OF elem 0")
            expect((try setCur.expect(.integer)).value[0] == 5, "DERWriter auto-sorted SET OF elem 1")
            expect((try setCur.expect(.integer)).value[0] == 9, "DERWriter auto-sorted SET OF elem 2")
            _ = try seqCur.expect(.utcTime)
            try seqCur.finish()
            try cur.finish()

            // Verify unsorted SET OF is rejected
            let unsortedSet: [UInt8] = [0x31, 0x06, 0x02, 0x01, 0x09, 0x02, 0x01, 0x02]
            var badSetCur = DERCursor(unsortedSet.span)
            var caughtUnsorted = false
            do { _ = try badSetCur.enterSetOf(enforceCanonicalOrder: true) } catch .unsortedSetOf { caughtUnsorted = true }
            expect(caughtUnsorted, "DERCursor rejects unsorted SET OF")

            // Verify nesting depth limit (> 50 nested SEQUENCEs)
            var deep: [UInt8] = [0x05, 0x00]
            for _ in 0..<55 {
                var next: [UInt8] = [0x30]
                if deep.count < 128 { next.append(UInt8(deep.count)) }
                else { next.append(0x81); next.append(UInt8(deep.count)) }
                next += deep
                deep = next
            }
            var dCur = DERCursor(deep.span)
            var hitDepthCap = false
            do {
                for _ in 0..<55 { dCur = try dCur.enter(.sequence) }
            } catch .nestingDepthExceeded {
                hitDepthCap = true
            }
            expect(hitDepthCap, "DERCursor enforces maximum nesting depth 50")

            // SIMDBase64 roundtrip on > 64 bytes (exercises 16-byte NEON decode path)
            let b64Enc = SIMDBase64.encode(bigPT.span, lineLength: 64)
            let b64Dec = SIMDBase64.decodeIgnoringWhitespace(b64Enc.span)
            expect(constantTimeEqual(b64Dec.span, bigPT.span), "SIMDBase64 1073B roundtrip")
        } catch {
            fail("ASN1 codec test failed")
        }
        print("PASS: ASN1 Bidirectional DERWriter/DERCursor, OID, SET OF, Depth Guard & SIMDBase64")

        // 12. CryptoX509: Single-Buffer X.509 v3, Validity, BasicConstraints, SAN DNS + Typed IP, SPKI Pin & PEMDocument
        let certDER = makeSyntheticX509v3Cert(
            cn: "example.com",
            sanDNS: "*.example.com",
            notBeforeTag: 0x17, notBeforeASCII: "250101000000Z",
            notAfterTag: 0x18, notAfterASCII: "20500101000000Z",
            isCA: true, pathLen: 1
        )
        guard let cert = X509Certificate(der: certDER.span) else {
            fail("X509Certificate failed to parse synthetic v3 cert")
        }
        expect(cert.commonName == "example.com", "X509 CN")
        expect(cert.basicConstraints == X509BasicConstraints(isCA: true, pathLenConstraint: 1), "X509 BasicConstraints")
        expect(cert.validity == X509Validity(notBefore: 1735689600, notAfter: 2524608000), "X509 UTCTime/GeneralizedTime")
        expect(cert.matchesHostname("api.example.com"), "X509 wildcard SAN match")
        expect(!cert.matchesHostname("deep.sub.example.com"), "X509 wildcard rejects multi-label")
        expect(!cert.matchesHostname("evil.org"), "X509 rejects wrong host")

        // Encode cert via PEMDocument with >64 bytes of prefix comment to exercise SIMDKit 64-byte marker scan + SIMD Base64
        var pem = asciiBytes("# Leading padding comment exceeding sixty-four bytes so SIMDKit 64-byte scan runs!\n")
        pem += PEMDocument(discriminator: "CERTIFICATE", derBytes: certDER).serializePEM()
        let store = X509TrustStore(pemBytes: pem.span)
        expect(store.count == 1, "X509TrustStore SIMD PEM loader parsed 1 cert")

        // Evaluate declarative CertificateTrustPolicy
        var policy = CertificateTrustPolicy.tlsServer(hostname: "api.example.com", evaluationTime: 1750000000)
        policy.pinnedSPKISHA256 = [cert.spkiSHA256]
        expect(store.evaluate([cert], policy: policy) == .trusted, "Policy valid host + time + SPKI pin")

        var expiredPolicy = policy
        expiredPolicy.evaluationTime = 2600000000
        expect(store.evaluate([cert], policy: expiredPolicy) == .untrusted(.expiredOrNotYetValid), "Policy rejects expired cert")

        var futurePolicy = policy
        futurePolicy.evaluationTime = 1700000000
        expect(store.evaluate([cert], policy: futurePolicy) == .untrusted(.expiredOrNotYetValid), "Policy rejects not-yet-valid cert")

        var badHostPolicy = policy
        badHostPolicy.hostname = "evil.org"
        expect(store.evaluate([cert], policy: badHostPolicy) == .untrusted(.hostnameMismatch), "Policy rejects hostname mismatch")

        var badPinPolicy = policy
        badPinPolicy.pinnedSPKISHA256 = [sha256Abc]
        expect(store.evaluate([cert], policy: badPinPolicy) == .untrusted(.pinMismatch), "Policy rejects SPKI pin mismatch")
        print("PASS: CryptoX509 Single-Buffer v3, Validity, BasicConstraints, SAN, SPKI Pin & SIMD PEM Store")

        // 13. Deep Correctness, Edge-Case & Official KAT Verification Suite
        // 13a. FIPS 180-4 1,000,000 × 'a' + odd-boundary streaming SHA-256 / SHA-384 / SHA-512
        do {
            let millionA = [UInt8](repeating: 0x61, count: 1_000_000)
            expectHex(SHA256.hash(data: millionA.span).span, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", "FIPS 180-4 SHA-256(1M 'a')")
            expectHex(SHA384.hash(data: millionA.span).span, "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985", "FIPS 180-4 SHA-384(1M 'a')")
            expectHex(SHA512.hash(data: millionA.span).span, "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b", "FIPS 180-4 SHA-512(1M 'a')")

            // Verify odd-chunk streaming matches one-shot across 64B/128B block boundaries
            var sample = [UInt8](repeating: 0, count: 777)
            for i in 0..<777 { sample[i] = UInt8(truncatingIfNeeded: i &* 37 &+ 13) }
            let ref256 = SHA256.hash(data: sample.span)
            let ref512 = SHA512.hash(data: sample.span)
            var h256 = SHA256(), h512 = SHA512()
            let splits = [1, 3, 7, 55, 56, 63, 64, 65, 127, 128, 129, 79]
            var off = 0
            for sz in splits {
                let slice = sample.span.extracting(off..<(off &+ sz))
                h256.update(data: slice)
                h512.update(data: slice)
                off &+= sz
            }
            expect(h256.finalize() == ref256, "SHA-256 odd-chunk streaming matches one-shot")
            expect(h512.finalize() == ref512, "SHA-512 odd-chunk streaming matches one-shot")
        }

        // 13b. NIST SP 800-38D AES-GCM Test Case 1 (empty) & Test Case 2 (16B) + ALL 8-way stitched boundary sizes + PreparedKey equivalence + tamper isolation
        do {
            let zeroKey = [UInt8](repeating: 0, count: 16)
            let zeroIV = [UInt8](repeating: 0, count: 12)
            let emptyData: [UInt8] = []
            let tc1 = try! AESGCM.seal(plaintext: emptyData.span, using: zeroKey.span, nonce: zeroIV.span, authenticating: emptyData.span)
            expectHex(tc1.tag.span, "58e2fccefa7e3061367f1d57a4e7455a", "NIST SP 800-38D GCM TC1 tag")
            let zeroPT16 = [UInt8](repeating: 0, count: 16)
            let tc2 = try! AESGCM.seal(plaintext: zeroPT16.span, using: zeroKey.span, nonce: zeroIV.span, authenticating: emptyData.span)
            expectHex(tc2.ciphertext.span, "0388dace60b6a392f328c2b971b2fe78", "NIST SP 800-38D GCM TC2 ct")
            expectHex(tc2.tag.span, "ab6e47d42cec13bdf53a67b21257bddf", "NIST SP 800-38D GCM TC2 tag")

            // Test every stitched boundary size (0..513 + 1024) for BOTH AES-128 & AES-256, one-shot == PreparedKey, plus tamper isolation!
            let keys: [[UInt8]] = [aes128Key, aes256Key]
            let sizes = [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 191, 192, 193, 255, 256, 257, 384, 513, 1024]
            let aadSizes = [0, 5, 16, 65, 131]
            for kBytes in keys {
                let prep = try! AESGCM.PreparedKey(key: kBytes.span)
                for sz in sizes {
                    var pt = [UInt8](repeating: 0, count: sz)
                    for i in 0..<sz { pt[i] = UInt8(truncatingIfNeeded: i &* 29 &+ 7) }
                    let aadSz = aadSizes[sz % aadSizes.count]
                    var aad = [UInt8](repeating: 0, count: aadSz)
                    for i in 0..<aadSz { aad[i] = UInt8(truncatingIfNeeded: i &* 17 &+ 3) }

                    var ct1 = [UInt8](repeating: 0, count: max(sz, 1))
                    var tag1 = InlineArray<16, UInt8>(repeating: 0)
                    do {
                        var cms = ct1.mutableSpan; var tms = tag1.mutableSpan
                        try! AESGCM.seal(plaintext: pt.span, into: &cms, tag: &tms, using: kBytes.span, nonce: aes128IV.span, authenticating: aad.span)
                    }
                    var ct2 = [UInt8](repeating: 0, count: max(sz, 1))
                    var tag2 = InlineArray<16, UInt8>(repeating: 0)
                    do {
                        var cms = ct2.mutableSpan; var tms = tag2.mutableSpan
                        try! prep.seal(plaintext: pt.span, into: &cms, tag: &tms, nonce: aes128IV.span, authenticating: aad.span)
                    }
                    expect(constantTimeEqual(ct1.span.extracting(first: sz), ct2.span.extracting(first: sz)), "AESGCM one-shot == PreparedKey ct (sz=\(sz))")
                    expect(constantTimeEqual(tag1.span, tag2.span), "AESGCM one-shot == PreparedKey tag (sz=\(sz))")

                    // Open with PreparedKey
                    var dec = [UInt8](repeating: 0xCC, count: max(sz, 1))
                    do {
                        var dms = dec.mutableSpan
                        try! prep.open(ciphertext: ct2.span.extracting(first: sz), tag: tag2.span, into: &dms, nonce: aes128IV.span, authenticating: aad.span)
                    }
                    expect(constantTimeEqual(dec.span.extracting(first: sz), pt.span), "AESGCM PreparedKey open roundtrip (sz=\(sz))")

                    // Verify tampered tag rejects AND leaves destination buffer untouched (authenticate-before-decrypt)
                    var badTag = tag2
                    badTag[15] ^= 0x01
                    var sentinel = [UInt8](repeating: 0xEE, count: max(sz, 1))
                    var authFailed = false
                    do {
                        var sms = sentinel.mutableSpan
                        try prep.open(ciphertext: ct2.span.extracting(first: sz), tag: badTag.span, into: &sms, nonce: aes128IV.span, authenticating: aad.span)
                    } catch .authenticationFailure {
                        authFailed = true
                    } catch {
                        fail("Unexpected AESGCM error")
                    }
                    expect(authFailed, "AESGCM must reject 1-bit tag flip (sz=\(sz))")
                    for i in 0..<sz { expect(sentinel[i] == 0xEE, "AESGCM must not write plaintext on auth failure") }
                }
            }
        }

        // 13c. RFC 7748 X25519 low-order small-subgroup point rejection (all 7 known low-order points)
        do {
            let lowOrderHex = [
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0100000000000000000000000000000000000000000000000000000000000000",
                "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
                "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            ]
            let priv = Curve25519.KeyAgreement.PrivateKey()
            for h in lowOrderHex {
                let pub = try! Curve25519.KeyAgreement.PublicKey(rawRepresentation: decodeHex(h).span)
                var rejected = false
                do { _ = try priv.sharedSecretFromKeyAgreement(with: pub) } catch .invalidKeyMaterial { rejected = true } catch {}
                expect(rejected, "X25519 must reject low-order point \(h)")
            }
        }

        // 13d. RFC 8032 Ed25519 Vector 3 ('af82') + non-canonical S >= L + non-canonical y >= p + random sign/verify
        do {
            let seed3 = decodeHex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
            let pub3 = decodeHex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
            let sig3 = decodeHex("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")
            let msg3: [UInt8] = [0xAF, 0x82]
            let sk3 = try! Ed25519.Signing.PrivateKey(rawRepresentation: seed3.span)
            expect(constantTimeEqual(sk3.publicKey.span, pub3.span), "RFC 8032 Ed25519 vector 3 pubkey")
            let outSig3 = sk3.signature(for: msg3.span)
            expect(constantTimeEqual(outSig3.span, sig3.span), "RFC 8032 Ed25519 vector 3 sign")
            expect(Ed25519.verify(signature: sig3.span, message: msg3.span, publicKey: pub3.span), "RFC 8032 Ed25519 vector 3 verify")

            // Non-canonical S == L must be rejected
            var badS = sig3
            let orderLBytes = decodeHex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
            for i in 0..<32 { badS[32 &+ i] = orderLBytes[i] }
            expect(!Ed25519.verify(signature: badS.span, message: msg3.span, publicKey: pub3.span), "Ed25519 must reject S >= L")

            // Non-canonical y == p = 2^255 - 19 in public key must be rejected
            let nonCanonicalP = decodeHex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
            expect(!Ed25519.verify(signature: sig3.span, message: msg3.span, publicKey: nonCanonicalP.span), "Ed25519 must reject y >= p")

            // 8 random Ed25519 sign/verify roundtrips (tests wNAF verify across random scalars)
            for iter in 0..<8 {
                let rsk = Ed25519.Signing.PrivateKey()
                let m = [UInt8](repeating: UInt8(iter &+ 1), count: iter &* 19 &+ 1)
                let rs = rsk.signature(for: m.span)
                expect(rsk.publicKey.isValidSignature(rs.span, for: m.span), "Random Ed25519 sign/verify #\(iter)")
            }
        }

        // 13e. NIST P-256 off-curve & >= p coordinate rejection + ML-KEM-768 invalid ek modulus rejection
        do {
            var badP256Pub = p256Pub
            badP256Pub[64] ^= 0x01 // off-curve point
            let p256Priv = P256.KeyAgreement.PrivateKey()
            var rejectedOffCurve = false
            do { _ = try p256Priv.sharedSecret(withPeerSEC1: badP256Pub.span) } catch .invalidKeyMaterial { rejectedOffCurve = true } catch {}
            expect(rejectedOffCurve, "P-256 must reject off-curve SEC1 public key")

            var overflowP256 = [UInt8](repeating: 0xFF, count: 65)
            overflowP256[0] = 0x04
            var rejectedOverflow = false
            do { _ = try p256Priv.sharedSecret(withPeerSEC1: overflowP256.span) } catch .invalidKeyMaterial { rejectedOverflow = true } catch {}
            expect(rejectedOverflow, "P-256 must reject coordinate >= p")

            var badEK = [UInt8](repeating: 0xFF, count: MLKEM768.encapsulationKeyByteCount)
            var rejectedBadEK = false
            do { _ = try MLKEM768.PublicKey(rawRepresentation: badEK.span) } catch .invalidKeyMaterial { rejectedBadEK = true } catch {}
            expect(rejectedBadEK, "ML-KEM-768 must reject encapsulation key coefficient >= 3329")
            badEK[0] = 0
        }
        print("PASS: Deep Correctness & KAT Audit (FIPS 180-4 1M, NIST GCM 0..1024B + Tamper Isolation, X25519 Small-Subgroup, RFC 8032 Ed25519 Edge Cases, P-256 Off-Curve, FIPS 203 Modulus)")

        print("NetTypes + ASN1 + CryptoCore + CryptoX509 pure Embedded Swift tests: ALL PASSED!")
    }
}
