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

        #expect(ExportedKotlinPackages.io.github.kotlinmania.pyjwt.fromBase64urlUint(value: "AQAB").toInt() == 65537)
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


@Suite
struct CryptoAlgorithmsSwiftExportTests {
    @Test
    func asymmetricJwtAndPyJwkRoundTrips() {
        #expect(ExportedKotlinPackages.io.github.kotlinmania.pyjwt.hasCrypto)

        let defaults = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.getDefaultAlgorithms()
        #expect(defaults["RS256"] != nil)
        #expect(defaults["ES256"] != nil)
        #expect(defaults["EdDSA"] != nil)

        let jws = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.PyJWS(algorithms: nil, options: nil)
        func assertDecodedPayloadEquals(
            _ decodedAny: Any?,
            expectedJson: Swift.String
        ) {
            let decoded = decodedAny as? ExportedKotlinPackages.kotlin.ByteArray
            #expect(decoded != nil)
            let expected = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.forceBytes(value: expectedJson)
            #expect(decoded?.size == expected.size)
            if let decoded, decoded.size == expected.size {
                for idx in 0..<expected.size {
                    #expect(decoded[idx] == expected[idx])
                }
            }
        }

        let rsaPrivPem = """
        -----BEGIN RSA PRIVATE KEY-----
        MIIEpQIBAAKCAQEA1HgzBfJv2cOjQryCwe8NEelriOTNFWKZUivevUrRhlqcmZJd
        CvuCJRr+xCN+OmO8qwgJJR98feNujxVg+J9Ls3/UOA4HcF9nYH6aqVXELAE8Hk/A
        Lvxi96ms1DDuAvQGaYZ+lANxlvxeQFOZSbjkz/9mh8aLeGKwqJLp3p+OhUBQpwvA
        UAPg82+OUtgTW3nSljjeFr14B8qAneGSc/wl0ni++1SRZUXFSovzcqQOkla3W27r
        rLfrD6LXgj/TsDs4vD1PnIm1zcVenKT7TfYI17bsG/O/Wecwz2Nl19pL7gDosNru
        F3ogJWNq1Lyn/ijPQnkPLpZHyhvuiycYcI3DiQIDAQABAoIBAQCt9uzwBZ0HVGQs
        lGULnUu6SsC9iXlR9TVMTpdFrij4NODb7Tc5cs0QzJWkytrjvB4Se7XhK3KnMLyp
        cvu/Fc7J3fRJIVN98t+V5pOD6rGAxlIPD4Vv8z6lQcw8wQNgb6WAaZriXh93XJNf
        YBO2hSj0FU5CBZLUsxmqLQBIQ6RR/OUGAvThShouE9K4N0vKB2UPOCu5U+d5zS3W
        44Q5uatxYiSHBTYIZDN4u27Nfo5WA+GTvFyeNsO6tNNWlYfRHSBtnm6SZDY/5i4J
        fxP2JY0waM81KRvuHTazY571lHM/TTvFDRUX5nvHIu7GToBKahfVLf26NJuTZYXR
        5c09GAXBAoGBAO7a9M/dvS6eDhyESYyCjP6w61jD7UYJ1fudaYFrDeqnaQ857Pz4
        BcKx3KMmLFiDvuMgnVVj8RToBGfMV0zP7sDnuFRJnWYcOeU8e2sWGbZmWGWzv0SD
        +AhppSZThU4mJ8aa/tgsepCHkJnfoX+3wN7S9NfGhM8GDGxTHJwBpxINAoGBAOO4
        ZVtn9QEblmCX/Q5ejInl43Y9nRsfTy9lB9Lp1cyWCJ3eep6lzT60K3OZGVOuSgKQ
        vZ/aClMCMbqsAAG4fKBjREA6p7k4/qaMApHQum8APCh9WPsKLaavxko8ZDc41kZt
        hgKyUs2XOhW/BLjmzqwGryidvOfszDwhH7rNVmRtAoGBALYGdvrSaRHVsbtZtRM3
        imuuOCx1Y6U0abZOx9Cw3PIukongAxLlkL5G/XX36WOrQxWkDUK930OnbXQM7ZrD
        +5dW/8p8L09Zw2VHKmb5eK7gYA1hZim4yJTgrdL/Y1+jBDz+cagcfWsXZMNfAZxr
        VLh628x0pVF/sof67pqVR9UhAoGBAMcQiLoQ9GJVhW1HMBYBnQVnCyJv1gjBo+0g
        emhrtVQ0y6+FrtdExVjNEzboXPWD5Hq9oKY+aswJnQM8HH1kkr16SU2EeN437pQU
        zKI/PtqN8AjNGp3JVgLioYp/pHOJofbLA10UGcJTMpmT9ELWsVA8P55X1a1AmYDu
        y9f2bFE5AoGAdjo95mB0LVYikNPa+NgyDwLotLqrueb9IviMmn6zKHCwiOXReqXD
        X9slB8RA15uv56bmN04O//NyVFcgJ2ef169GZHiRFIgIy0Pl8LYkMhCYKKhyqM7g
        xN+SqGqDTKDC22j00S7jcvCaa1qadn1qbdfukZ4NXv7E2d/LO0Y2Kkc=
        -----END RSA PRIVATE KEY-----
        """
        let rsaSshPub = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDUeDMF8m/Zw6NCvILB7w0R6WuI5M0VYplSK969StGGWpyZkl0K+4IlGv7EI346Y7yrCAklH3x9426PFWD4n0uzf9Q4DgdwX2dgfpqpVcQsATweT8Au/GL3qazUMO4C9AZphn6UA3GW/F5AU5lJuOTP/2aHxot4YrCokunen46FQFCnC8BQA+Dzb45S2BNbedKWON4WvXgHyoCd4ZJz/CXSeL77VJFlRcVKi/NypA6SVrdbbuust+sPoteCP9OwOzi8PU+cibXNxV6cpPtN9gjXtuwb879Z5zDPY2XX2kvuAOiw2u4XeiAlY2rUvKf+KM9CeQ8ulkfKG+6LJxhwjcOJ aasmundo@mair.local"
        let rsaToken = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.encode(
            payload: ["sub": "swift-rsa"],
            key: rsaPrivPem,
            algorithm: "RS256",
            headers: nil,
            jsonEncoder: nil,
            sortHeaders: true
        )
        let rsaDecoded = jws.decode(
            jwt: rsaToken,
            key: rsaSshPub,
            algorithms: ["RS256"],
            options: nil,
            detachedPayload: nil,
            kwargs: [:]
        )
        assertDecodedPayloadEquals(rsaDecoded, expectedJson: #"{"sub":"swift-rsa"}"#)

        let rs256 = defaults["RS256"]!
        let msgBytes = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.forceBytes(value: "swift-rsa-payload")
        let rsaSig = rs256.sign(msg: msgBytes, key: rs256.prepareKey(key: rsaPrivPem))
        let rsaPreparedPub = rs256.prepareKey(key: rsaSshPub)
        #expect(rs256.verify(msg: msgBytes, key: rsaPreparedPub, sig: rsaSig))
        #expect(!rs256.verify(msg: ExportedKotlinPackages.io.github.kotlinmania.pyjwt.forceBytes(value: "tampered"), key: rsaPreparedPub, sig: rsaSig))

        let ecPrivPem = """
        -----BEGIN PRIVATE KEY-----
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2nninfu2jMHDwAbn
        9oERUhRADS6duQaJEadybLaa0YShRANCAAQfMBxRZKUYEdy5/fLdGI2tYj6kTr50
        PZPt8jOD23rAR7dhtNpG1ojqopmH0AH5wEXadgk8nLCT4cAPK59Qp9Ek
        -----END PRIVATE KEY-----
        """
        let ecPubPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHzAcUWSlGBHcuf3y3RiNrWI+pE6+
        dD2T7fIzg9t6wEe3YbTaRtaI6qKZh9AB+cBF2nYJPJywk+HADyufUKfRJA==
        -----END PUBLIC KEY-----
        """
        let ecToken = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.encode(
            payload: ["sub": "swift-ec"],
            key: ecPrivPem,
            algorithm: "ES256",
            headers: nil,
            jsonEncoder: nil,
            sortHeaders: true
        )
        let ecDecoded = jws.decode(
            jwt: ecToken,
            key: ecPubPem,
            algorithms: ["ES256"],
            options: nil,
            detachedPayload: nil,
            kwargs: [:]
        )
        assertDecodedPayloadEquals(ecDecoded, expectedJson: #"{"sub":"swift-ec"}"#)

        let edPrivPem = """
        -----BEGIN PRIVATE KEY-----
        MC4CAQAwBQYDK2VwBCIEIJb2MBNIWqpJ2zwLlbw8JkHNPIBkFCv/g127aQI7dQ1Q
        -----END PRIVATE KEY-----
        """
        let edPubPem = """
        -----BEGIN PUBLIC KEY-----
        MCowBQYDK2VwAyEASmyuOjH4q3bPqsOwf61G4jBH5L2g9kWnCDOp/7IOHKg=
        -----END PUBLIC KEY-----
        """
        let edToken = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.encode(
            payload: ["sub": "swift-ed"],
            key: edPrivPem,
            algorithm: "EdDSA",
            headers: nil,
            jsonEncoder: nil,
            sortHeaders: true
        )
        let edDecoded = jws.decode(
            jwt: edToken,
            key: edPubPem,
            algorithms: ["EdDSA"],
            options: nil,
            detachedPayload: nil,
            kwargs: [:]
        )
        assertDecodedPayloadEquals(edDecoded, expectedJson: #"{"sub":"swift-ed"}"#)

        let edJwkJson = #"{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
        let edJwk = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.PyJWK.Companion.shared.fromJson(data: edJwkJson, algorithm: nil)
        #expect(edJwk.algorithmName == "EdDSA")
        #expect(edJwk.keyType == "OKP")
        let jwkToken = ExportedKotlinPackages.io.github.kotlinmania.pyjwt.encode(
            payload: ["sub": "swift-pyjwk"],
            key: edJwk,
            algorithm: "EdDSA",
            headers: nil,
            jsonEncoder: nil,
            sortHeaders: true
        )
        let jwkDecoded = jws.decode(
            jwt: jwkToken,
            key: edJwk,
            algorithms: ["EdDSA"],
            options: nil,
            detachedPayload: nil,
            kwargs: [:]
        )
        assertDecodedPayloadEquals(jwkDecoded, expectedJson: #"{"sub":"swift-pyjwk"}"#)
    }
}
