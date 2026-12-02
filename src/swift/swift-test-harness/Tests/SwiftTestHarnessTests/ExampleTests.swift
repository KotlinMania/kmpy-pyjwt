import Foundation
import KmpyPyjwt
#if canImport(Testing)
import Testing

@Suite("KmpyPyjwt Swift Export Tests")
struct KmpyPyjwtExportTests {
    @Test("PyJWT encode, HS256 verification, utils, PyJWK, and PyJWKSet work via Swift Export")
    func testPyJwtExports() throws {
        let jwt = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.PyJWT(options: nil)
        let secret = "your-256-bit-secret-of-sufficient-length"
        let token = jwt.encode(
            payload: ["sub": "user-123", "iss": "kotlinmania", "admin": true],
            key: secret,
            algorithm: "HS256",
            headers: ["kid": "key-1"],
            jsonEncoder: nil,
            sortHeaders: true
        )
        let parts = token.split(separator: ".").map(String.init)
        #expect(parts.count == 3)

        let hs256 = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.getAlgorithmByName(algName: "HS256")
        let signingInput = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.forceBytes(
            value: "\(parts[0]).\(parts[1])"
        )
        let secretBytes = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.forceBytes(value: secret)
        let sigBytes = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.base64urlDecode(input: parts[2])
        #expect(hs256.verify(msg: signingInput, key: secretBytes, sig: sigBytes))

        let tamperedInput = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.forceBytes(
            value: "\(parts[0]).e30"
        )
        #expect(!hs256.verify(msg: tamperedInput, key: secretBytes, sig: sigBytes))

        #expect(ExportedKotlinPackages.io.github.kotlinmania.pyjwt.fromBase64urlUint(value: "AQAB") == 65537)
        let sshBytes = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.forceBytes(value: "ssh-ed25519 any")
        #expect(ExportedKotlinPackages.io.github.kotlinmania.pyjwt.isSshKey(key: sshBytes))

        let jwk = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.PyJWK.Companion.shared.fromDict(
            obj: ["kty": "oct", "k": "secret-k", "kid": "oct-1", "alg": "HS256"],
            algorithm: nil
        )
        let keySet = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.PyJWKSet.Companion.shared.fromDict(
            obj: ["keys": [["kty": "oct", "k": "secret-k", "kid": "oct-1", "alg": "HS256"]]]
        )
        #expect(jwk.keyId == "oct-1")
        #expect(keySet.keys.count == 1)
    }
}
#elseif canImport(XCTest)
import XCTest

final class KmpyPyjwtExportTests: XCTestCase {
    func testPyJwtExports() throws {
        let jwt = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.PyJWT(options: nil)
        let secret = "your-256-bit-secret-of-sufficient-length"
        let token = jwt.encode(
            payload: ["sub": "user-123", "iss": "kotlinmania", "admin": true],
            key: secret,
            algorithm: "HS256",
            headers: ["kid": "key-1"],
            jsonEncoder: nil,
            sortHeaders: true
        )
        let parts = token.split(separator: ".").map(String.init)
        XCTAssertEqual(parts.count, 3)

        let hs256 = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.getAlgorithmByName(algName: "HS256")
        let signingInput = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.forceBytes(
            value: "\(parts[0]).\(parts[1])"
        )
        let secretBytes = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.forceBytes(value: secret)
        let sigBytes = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.base64urlDecode(input: parts[2])
        XCTAssertTrue(hs256.verify(msg: signingInput, key: secretBytes, sig: sigBytes))

        let tamperedInput = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.forceBytes(
            value: "\(parts[0]).e30"
        )
        XCTAssertFalse(hs256.verify(msg: tamperedInput, key: secretBytes, sig: sigBytes))

        XCTAssertEqual(ExportedKotlinPackages.io.github.kotlinmania.pyjwt.fromBase64urlUint(value: "AQAB"), 65537)
    }
}
#endif
