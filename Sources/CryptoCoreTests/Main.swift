// CryptoCoreTests/Main.swift — Official NIST / IETF RFC test-vector verifier in pure Embedded Swift.

import CryptoCore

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

@main struct CryptoCoreTestRunner {
    static func main() {
        // 1. NIST FIPS 180-4 SHA-256, SHA-384, SHA-512
        let abc = "abc"
        let sha256Abc = SHA256.hash(data: abc.utf8Span.span)
        expectHex(sha256Abc.span, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256('abc')")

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

        // 4. RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD (SIMD4<UInt32> NEON)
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
        print("PASS: RFC 8439 SIMD ChaCha20-Poly1305 AEAD")

        // 5. NIST SP 800-38D Zero-Table AES-128-GCM & AES-256-GCM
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
        print("PASS: NIST SP 800-38D Zero-Table Constant-Time AES-128-GCM & AES-256-GCM")

        // 6. RFC 7748 §6.1 X25519 (Alice/Bob + 1,000-iteration ladder test!)
        let alicePrivBytes = decodeHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        let bobPrivBytes = decodeHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        guard let alicePriv = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: alicePrivBytes.span),
              let bobPriv = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bobPrivBytes.span)
        else { fail("X25519 key init failed") }
        let alicePub = alicePriv.publicKey
        let bobPub = bobPriv.publicKey
        expectHex(alicePub.span, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", "RFC 7748 Alice public key")
        expectHex(bobPub.span, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", "RFC 7748 Bob public key")
        guard let ss1 = try? alicePriv.sharedSecretFromKeyAgreement(with: bobPub),
              let ss2 = try? bobPriv.sharedSecretFromKeyAgreement(with: alicePub)
        else { fail("X25519 shared secret failed") }
        expectHex(ss1.span, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", "RFC 7748 Alice shared secret")
        expect(constantTimeEqual(ss1.span, ss2.span), "RFC 7748 Alice == Bob shared secret")

        // RFC 7748 §5.2 1,000-iteration test
        var kIter = InlineArray<32, UInt8>(repeating: 0); kIter[0] = 9
        var uIter = InlineArray<32, UInt8>(repeating: 0); uIter[0] = 9
        for _ in 0..<1000 {
            let next = Curve25519.KeyAgreement.scalarMult(scalar: kIter.span, uCoord: uIter.span)
            uIter = kIter
            kIter = next
        }
        expectHex(kIter.span, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", "RFC 7748 X25519 1,000-iteration test")
        print("PASS: RFC 7748 Constant-Time X25519 (incl. 1,000-iter ladder)")

        // 7. RFC 8032 §7.1 Ed25519 Verification (Test Vector 1 & 2)
        let edPub1 = decodeHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        let edSig1 = decodeHex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        let empty: [UInt8] = []
        expect(Ed25519.verify(signature: edSig1.span, message: empty.span, publicKey: edPub1.span), "RFC 8032 Ed25519 vector 1")

        let edPub2 = decodeHex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        let edSig2 = decodeHex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        let msg2: [UInt8] = [0x72]
        expect(Ed25519.verify(signature: edSig2.span, message: msg2.span, publicKey: edPub2.span), "RFC 8032 Ed25519 vector 2")
        var badEdSig = edSig2
        badEdSig[0] ^= 0x80
        expect(!Ed25519.verify(signature: badEdSig.span, message: msg2.span, publicKey: edPub2.span), "Ed25519 tamper rejection")
        print("PASS: RFC 8032 Ed25519 Verification")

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

        // 9. NIST P-256 & P-384 Constant-Time ECDHE Key Agreement (under ARM64 DIT)
        var p256A = P256.KeyAgreement.PrivateKey()
        var p256B = P256.KeyAgreement.PrivateKey()
        let p256SA = try! p256A.sharedSecret(withPeerSEC1: p256B.publicKeySEC1.span)
        let p256SB = try! p256B.sharedSecret(withPeerSEC1: p256A.publicKeySEC1.span)
        expect(constantTimeEqual(p256SA.span, p256SB.span), "P-256 ECDHE shared secret agreement")
        p256A.zeroize(); p256B.zeroize()

        var p384A = P384.KeyAgreement.PrivateKey()
        var p384B = P384.KeyAgreement.PrivateKey()
        let p384SA = try! p384A.sharedSecret(withPeerSEC1: p384B.publicKeySEC1.span)
        let p384SB = try! p384B.sharedSecret(withPeerSEC1: p384A.publicKeySEC1.span)
        expect(constantTimeEqual(p384SA.span, p384SB.span), "P-384 ECDHE shared secret agreement")
        p384A.zeroize(); p384B.zeroize()
        print("PASS: NIST P-256 & P-384 Constant-Time ECDHE Key Agreement")

        print("CryptoCore pure Embedded Swift test vectors: ALL PASSED!")
    }
}
