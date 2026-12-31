import ASN1
@testable import CryptoCore
import CryptoX509
import Testing

/// Makes certificates that are right but for what a test wants wrong.
struct Maker {
    let name: String
    let seed: [UInt8]
    init(_ name: String, _ seed: UInt8) { self.name = name; self.seed = [UInt8](repeating: seed, count: 32) }

    static func oid(_ parts: UInt...) -> ASN1ObjectIdentifier { try! ASN1ObjectIdentifier(components: parts) }
    static let ed25519 = oid(1, 3, 101, 112)
    struct Extension { var oid: ASN1ObjectIdentifier, critical = true, value: [UInt8] }

    static func authority(_ is: Bool = true, path: Int64? = nil) -> Extension {
        var w = DERWriter()
        w.writeConstructed { w in if `is` { w.writeBoolean(true) }; if let path { w.writeInteger(path) } }
        return Extension(oid: oid(2, 5, 29, 19), value: w.finish())
    }
    static func names(_ all: [String]) -> Extension {
        var w = DERWriter()
        w.writeConstructed { w in for n in all { w.writeString(n, identifier: .contextSpecific(2, constructed: false)) } }
        return Extension(oid: oid(2, 5, 29, 17), critical: false, value: w.finish())
    }
    static func usage(_ bits: UInt8) -> Extension {
        var w = DERWriter(), b: [UInt8] = [bits]; b.reserveCapacity(1)
        w.writeBitString(b.span)
        return Extension(oid: oid(2, 5, 29, 15), value: w.finish())
    }
    static func purpose(_ parts: UInt...) -> Extension {
        var w = DERWriter()
        let o = try! ASN1ObjectIdentifier(components: parts)
        w.writeConstructed { $0.writeObjectIdentifier(o) }
        return Extension(oid: oid(2, 5, 29, 37), critical: false, value: w.finish())
    }

    /// A certificate for `other` that this one signs.
    func sign(_ other: Maker, _ extensions: [Extension], from: Int64 = 1_700_000_000, to: Int64 = 1_900_000_000, innerAlgorithm: ASN1ObjectIdentifier = ed25519, trailing: [UInt8] = []) -> X509Certificate? {
        func name(_ w: inout DERWriter, _ n: String) { w.writeConstructed { $0.writeConstructed(identifier: .set) { $0.writeConstructed { w in w.writeObjectIdentifier(Self.oid(2, 5, 4, 3)); w.writeString(n) } } } }
        var tbs = DERWriter()
        let key = try! Ed25519.Signing.PrivateKey(rawRepresentation: other.seed.span), theirs = [UInt8](capacity: 32) { o in for i in 0..<32 { o.append(key.publicKey.rawBytes[i]) } }
        tbs.writeConstructed { w in
            w.writeConstructed(identifier: .contextSpecific(0)) { $0.writeInteger(2) }
            w.writeInteger(7)
            w.writeConstructed { $0.writeObjectIdentifier(innerAlgorithm) }
            name(&w, self.name)
            w.writeConstructed { w in w.writeTime(epochSeconds: from); w.writeTime(epochSeconds: to) }
            name(&w, other.name)
            w.writeConstructed { w in w.writeConstructed { $0.writeObjectIdentifier(Self.ed25519) }; w.writeBitString(theirs.span) }
            w.writeConstructed(identifier: .contextSpecific(3)) { $0.writeConstructed { w in
                for e in extensions { w.writeConstructed { w in w.writeObjectIdentifier(e.oid); if e.critical { w.writeBoolean(true) }; w.writeOctetString(e.value.span) } }
            } }
        }
        let signed = tbs.finish(), mine = try! Ed25519.Signing.PrivateKey(rawRepresentation: seed.span), signature = mine.signature(for: signed.span)
        var all = DERWriter()
        all.writeConstructed { w in w.writeRawBytes(signed.span); w.writeConstructed { $0.writeObjectIdentifier(Self.ed25519) }; w.writeBitString(signature.span) }
        return X509Certificate(takingDER: all.finish() + trailing)
    }
}

@Suite struct ChainTests {
    typealias M = Maker
    static let now: Int64 = 1_800_000_000
    let root = M("Root", 1), middle = M("Middle", 2), lower = M("Lower", 3), site = M("Site", 4)
    func judge(_ chain: [X509Certificate?], host: String = "www.example.com", roots: [X509Certificate?]? = nil) -> TrustEvaluationResult {
        X509TrustStore(roots: (roots ?? [root.sign(root, [M.authority()])]).compactMap { $0 }).evaluate(chain.compactMap { $0 }, policy: .tlsServer(hostname: host, evaluationTime: Self.now))
    }
    var leaf: X509Certificate? { middle.sign(site, [M.names(["www.example.com", "*.example.org"]), M.purpose(1, 3, 6, 1, 5, 5, 7, 3, 1)]) }
    var good: X509Certificate? { root.sign(middle, [M.authority(), M.usage(0x06)]) }

    @Test func `a right chain is trusted, in any order, and with others in it`() {
        #expect(judge([leaf, good]) == .trusted)
        #expect(judge([leaf, M("Other", 9).sign(M("Else", 8), []), good]) == .trusted)
        #expect(judge([lower.sign(site, [M.names(["www.example.com"])]), root.sign(middle, [M.authority(path: 1)]), middle.sign(lower, [M.authority(path: 0)])]) == .trusted)
        #expect(judge([leaf]) == .untrusted(.untrustedRoot))
        // A root that an older one has signed, which nobody knows any more.
        #expect(judge([leaf, good, M("Old", 7).sign(root, [M.authority()])]) == .trusted)
    }
    @Test func `whoever isn't an authority can't sign`() {
        #expect(judge([leaf, root.sign(middle, [M.authority(false)])]) == .untrusted(.missingBasicConstraintsCA))
        #expect(judge([leaf, root.sign(middle, [])]) == .untrusted(.missingBasicConstraintsCA))
        #expect(judge([leaf, root.sign(middle, [M.authority(), M.usage(0x80)])]) == .untrusted(.missingBasicConstraintsCA))
        #expect(judge([lower.sign(site, [M.names(["www.example.com"])]), middle.sign(lower, [M.authority()]), root.sign(middle, [M.authority(path: 0)])]) == .untrusted(.pathLengthConstraintExceeded))
        // The right name, but another key.
        #expect(judge([M("Middle", 66).sign(site, [M.names(["www.example.com"])]), good]) == .untrusted(.untrustedRoot))
    }
    @Test func `what isn't understood isn't trusted`() {
        let odd = M.Extension(oid: M.oid(1, 2, 3, 4), value: [5, 0])
        #expect(judge([middle.sign(site, [M.names(["www.example.com"]), odd]), good]) == .untrusted(.unsupportedExtension))
        #expect(judge([middle.sign(site, [M.names(["www.example.com"]), M.Extension(oid: odd.oid, critical: false, value: [5, 0])]), good]) == .trusted)
        #expect(judge([leaf, root.sign(middle, [M.authority(), M.Extension(oid: M.oid(2, 5, 29, 30), critical: false, value: [0x30, 0])])]) == .untrusted(.unsupportedExtension))
        #expect(judge([middle.sign(site, [M.names(["www.example.com"]), M.purpose(1, 3, 6, 1, 5, 5, 7, 3, 3)]), good]) == .untrusted(.notForServers))
        #expect(middle.sign(site, [M.names(["a.b"]), M.names(["c.d"])]) == nil)
        #expect(middle.sign(site, [], innerAlgorithm: M.oid(1, 2, 840, 113_549, 1, 1, 11)) == nil)
        #expect(middle.sign(site, [], trailing: [0]) == nil)
    }
    @Test func `times and names have to be right`() {
        #expect(judge([middle.sign(site, [M.names(["www.example.com"])], to: Self.now - 1), good]) == .untrusted(.expiredOrNotYetValid))
        #expect(judge([leaf, root.sign(middle, [M.authority()], from: Self.now + 1)]) == .untrusted(.expiredOrNotYetValid))
        for (host, isRight) in ["WWW.Example.com": true, "www.example.com.": true, "a.example.org": true, "example.org": false, "a.b.example.org": false, ".example.org": false, "www.example.co": false, "": false, ".": false, "Site": false] {
            #expect((judge([leaf, good], host: host) == .trusted) == isRight, "\(host)")
        }
        // Too much, and a name that is only for people.
        #expect(judge([middle.sign(site, [M.names(["*.com", "*", "w*.example.com"])]), good], host: "example.com") == .untrusted(.hostnameMismatch))
        #expect(judge([middle.sign(M("www.example.com", 4), []), good]) == .untrusted(.hostnameMismatch))
        // [ and { differ in the same bit as letters do.
        #expect(judge([middle.sign(site, [M.names(["a[.example.com"])]), good], host: "a{.example.com") == .untrusted(.hostnameMismatch))
    }
    @Test func `keys are overwritten where they are`() {
        let key = SymmetricKey(randomByteCount: 64)
        key.wipe()
        var sum = 0
        for i in 0..<64 { sum += Int(key.span[i]) }
        #expect(sum == 0)
        var w = DERWriter(); w.writeSetOf(elements: [])
        #expect(w.finish() == [0x31, 0])
    }
}

@Suite struct PEMTests {
    @Test(arguments: [0, 1, 47, 48, 49, 200, 1000]) func `documents come back`(count: Int) {
        let bytes = (0..<count).map { UInt8(truncatingIfNeeded: $0 * 7) }, text = PEMDocument(discriminator: "THING", derBytes: bytes).serializePEM()
        let lines = String(decoding: text, as: UTF8.self).split(separator: "\n")
        #expect(lines.dropFirst().dropLast(2).allSatisfy { $0.count == 64 })
        let read = PEMDocument.parseAll(from: text.span, discriminator: "THING"), windows = Array(String(decoding: text, as: UTF8.self).replacing("\n", with: "\r\n").utf8)
        #expect(read.map(\.derBytes) == (count == 0 ? [] : [bytes]))
        #expect(PEMDocument.parseAll(from: windows.span, discriminator: "THING") == read)
    }
    @Test func `a damaged one is left out, and the next one read`() {
        var text = PEMDocument(discriminator: "THING", derBytes: Array(repeating: 1, count: 100)).serializePEM()
        text[40] = 0x2A
        text += PEMDocument(discriminator: "THING", derBytes: [1, 2, 3]).serializePEM()
        let read = PEMDocument.parseAll(from: text.span, discriminator: "THING")
        #expect(read.map(\.derBytes) == [[1, 2, 3]])
    }
}
