// upstream-python-test: pyjwt v2.15.1 tests/test_api_jws.py
package io.github.kotlinmania.pyjwt

import io.github.kotlinmania.kmpy.lang.PyHashlib
import io.github.kotlinmania.kmpy.lang.PyHmac
import io.github.kotlinmania.kmpy.lang.PyJson
import io.github.kotlinmania.kmpy.lang.PyWarnings
import io.github.kotlinmania.kmpy.lang.pyAsStringMap
import io.github.kotlinmania.kmpy.lang.pyBytesDecode
import io.github.kotlinmania.kmpy.lang.pyBytesJoin
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ApiJwsTest {
    private fun samplePayload(): ByteArray = "hello world".encodeToByteArray()

    @Test
    fun testRegisterAndUnregisterAlgorithmsAndAlgoParameter() {
        val jws = PyJWS()
        jws.registerAlgorithm("AAA", NoneAlgorithm())
        assertFailsWith<IllegalArgumentException> {
            jws.registerAlgorithm("AAA", NoneAlgorithm())
        }

        assertTrue("none" in jws.getAlgorithms())
        assertTrue("HS256" in jws.getAlgorithms())
        jws.unregisterAlgorithm("HS256")
        assertFalse("HS256" in jws.getAlgorithms())

        assertFailsWith<NoSuchElementException> {
            jws.unregisterAlgorithm("MISSING_ALG")
        }

        val restricted = PyJWS(algorithms = listOf("HS256"))
        assertFalse("none" in restricted.getAlgorithms())
        assertTrue("HS256" in restricted.getAlgorithms())
    }

    @Test
    fun testOptionsAndNonPersistence() {
        val payload = samplePayload()
        val jwsDisabled = PyJWS(options = mapOf("verify_signature" to false))
        assertEquals(false, jwsDisabled.options["verify_signature"])

        val jws = PyJWS()
        val token = jws.encode(payload, "secret")
        jws.decode(token, "secret", options = mapOf("verify_signature" to false))
        assertEquals(true, jws.options["verify_signature"])
    }

    @Test
    fun testEncodeDecodeAndAlgorithmsAllowList() {
        val jws = PyJWS()
        val payload = samplePayload()
        val token = jws.encode(payload, "secret", algorithm = "HS256")
        assertContentEquals(payload, jws.decode(token, "secret", algorithms = listOf("HS256")) as ByteArray)

        assertFailsWith<InvalidAlgorithmError> {
            jws.decode(token, "secret", algorithms = listOf("HS384"))
        }

        val unicodeJws =
            "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9" +
                ".eyJoZWxsbyI6ICJ3b3JsZCJ9" +
                ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        jws.decode(unicodeJws, "secret", algorithms = listOf("HS256"))
    }

    @Test
    fun testDecodeInvalidSegmentsAndHeaderErrors() {
        val jws = PyJWS()
        val missingSegErr =
            assertFailsWith<DecodeError> {
                jws.decode("eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJoZWxsbyI6ICJ3b3JsZCJ9", "secret", algorithms = listOf("HS256"))
            }
        assertEquals("Not enough segments", missingSegErr.message)

        val nonMapErr =
            assertFailsWith<DecodeError> {
                jws.decode(
                    "MQ.eyJoZWxsbyI6ICJ3b3JsZCJ9.tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8",
                    "secret",
                    algorithms = listOf("HS256"),
                )
            }
        assertEquals("Invalid header string: must be a json object", nonMapErr.message)

        val intTokenErr =
            assertFailsWith<DecodeError> {
                jws.decode(123, "secret", algorithms = listOf("HS256"))
            }
        assertTrue(intTokenErr.message.orEmpty().contains("Invalid token type"))
    }

    @Test
    fun testEncodeDefaultAlgorithmCaseSensitivityAndNone() {
        val jws = PyJWS()
        val payload = samplePayload()
        val msg = jws.encode(payload, "secret")
        val decoded = jws.decodeComplete(msg, "secret", algorithms = listOf("HS256"))
        assertEquals(mapOf<String, Any?>("alg" to "HS256", "typ" to "JWT"), decoded["header"])
        assertContentEquals(payload, decoded["payload"] as ByteArray)

        val caseErr =
            assertFailsWith<NotImplementedError> {
                jws.encode(payload, "none", algorithm = "hs256")
            }
        assertEquals("Algorithm not supported", caseErr.message)

        val noneWithHeaders = jws.encode(payload, key = null, headers = mapOf("alg" to "none"))
        val sigErr =
            assertFailsWith<DecodeError> {
                jws.decode(noneWithHeaders, algorithms = listOf("none"))
            }
        assertEquals("Signature verification failed", sigErr.message)

        val noneExplicit = jws.encode(payload, key = null, algorithm = "none")
        assertFailsWith<DecodeError> {
            jws.decode(noneExplicit, algorithms = listOf("none"))
        }
        jws.decode(noneExplicit, options = mapOf("verify_signature" to false))
    }

    @Test
    fun testEncodeAndDecodeWithJwk() {
        val jws = PyJWS()
        val payload = samplePayload()
        val jwk256 = PyJWK(mapOf("kty" to "oct", "alg" to "HS256", "k" to "c2VjcmV0"))
        val msg256 = jws.encode(payload, key = jwk256)
        val decoded = jws.decodeComplete(msg256, key = jwk256, algorithms = listOf("HS256"))
        assertEquals(mapOf<String, Any?>("alg" to "HS256", "typ" to "JWT"), decoded["header"])
        assertContentEquals(payload, decoded["payload"] as ByteArray)

        val jwk384 = PyJWK(mapOf("kty" to "oct", "alg" to "HS384", "k" to "c2VjcmV0"))
        val msg384 = jws.encode(payload, key = jwk384)
        assertEquals("HS384", jws.getUnverifiedHeader(msg384)["alg"])
        assertContentEquals(payload, jws.decode(msg384, key = jwk384) as ByteArray)

        val jwk512 = PyJWK(mapOf("kty" to "oct", "alg" to "HS512", "k" to "c2VjcmV0"))
        val hs256Token =
            (
                "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9." +
                    "aGVsbG8gd29ybGQ." +
                    "gEW0pdU4kxPthjtehYdhxB9mMOGajt1xCKlGGXDJ8PM"
            ).encodeToByteArray()
        assertFailsWith<InvalidAlgorithmError> {
            jws.decode(hs256Token, jwk512)
        }
        assertFailsWith<InvalidAlgorithmError> {
            jws.decode(hs256Token, jwk512, algorithms = listOf("HS256"))
        }
    }

    @Test
    fun testDecodeVectorBadSecretNoSecretAndMissingAlgo() {
        val jws = PyJWS()
        val payload = samplePayload()
        val exampleJws =
            (
                "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9." +
                    "aGVsbG8gd29ybGQ." +
                    "gEW0pdU4kxPthjtehYdhxB9mMOGajt1xCKlGGXDJ8PM"
            ).encodeToByteArray()
        assertContentEquals(payload, jws.decode(exampleJws, "secret", algorithms = listOf("HS256")) as ByteArray)

        val rightToken = jws.encode(payload, "foo")
        val badSig =
            assertFailsWith<InvalidSignatureError> {
                jws.decode(rightToken, "bar", algorithms = listOf("HS256"))
            }
        assertEquals("Signature verification failed", badSig.message)
        val asDecodeError: DecodeError = badSig
        assertEquals("Signature verification failed", asDecodeError.message)

        val noSecret =
            assertFailsWith<InvalidKeyError> {
                jws.decode(rightToken, algorithms = listOf("HS256"))
            }
        assertTrue(noSecret.message.orEmpty().contains("must not be empty"))

        assertFailsWith<InvalidAlgorithmError> {
            jws.decode("e30.eyJhIjo1fQ.KEh186CjVw_Q8FadjJcaVnE7hO5Z9nHBbU8TgbhHcBY".encodeToByteArray(), "secret", algorithms = listOf("HS256"))
        }
        assertFailsWith<NotImplementedError> {
            jws.encode(payload, "secret", algorithm = "HS1024")
        }
        val missingCrypto =
            assertFailsWith<NotImplementedError> {
                jws.encode(payload, "secret", algorithm = "RS256")
            }
        assertTrue(missingCrypto.message.orEmpty().contains("cryptography"))
    }

    @Test
    fun testSecretsHeadersPaddingAndBase64urlSegments() {
        val jws = PyJWS()
        val payload = samplePayload()
        val unicodeSecret = "\u00c2"
        val unicodeToken = jws.encode(payload, unicodeSecret)
        assertContentEquals(payload, jws.decode(unicodeToken, unicodeSecret, algorithms = listOf("HS256")) as ByteArray)

        val rawByteSecret = byteArrayOf(0xC2.toByte())
        val rawByteToken = jws.encode(payload, rawByteSecret)
        assertContentEquals(payload, jws.decode(rawByteToken, rawByteSecret, algorithms = listOf("HS256")) as ByteArray)

        for (sortHeaders in listOf(false, true)) {
            val sortedToken = jws.encode(payload, key = unicodeSecret, headers = mapOf("b" to "1", "a" to "2"), sortHeaders = sortHeaders)
            val headerJson = pyBytesDecode(base64urlDecode(sortedToken.split(".")[0].encodeToByteArray()))
            assertEquals(sortHeaders, headerJson.indexOf("\"a\"") < headerJson.indexOf("\"b\""))
        }

        assertTrue(
            assertFailsWith<DecodeError> {
                jws.decode("aeyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJoZWxsbyI6ICJ3b3JsZCJ9.tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8", "secret", algorithms = listOf("HS256"))
            }.message.orEmpty().contains("header padding"),
        )

        assertTrue(
            assertFailsWith<DecodeError> {
                jws.decode("eyJhbGciOiAiSFMyNTbpIiwgInR5cCI6ICJKV1QifQ==.eyJoZWxsbyI6ICJ3b3JsZCJ9.tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8", "secret", algorithms = listOf("HS256"))
            }.message.orEmpty().contains("Invalid header"),
        )

        val nestedHeader = ("[".repeat(200) + "]".repeat(200)).encodeToByteArray()
        val deepToken = pyBytesDecode(base64urlEncode(nestedHeader)) + ".eyJoZWxsbyI6ICJ3b3JsZCJ9.tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        val deepErr =
            assertFailsWith<DecodeError> {
                jws.decode(deepToken, "secret", algorithms = listOf("HS256"))
            }
        assertTrue(deepErr.message.orEmpty().contains("Invalid header"))

        assertTrue(
            assertFailsWith<DecodeError> {
                jws.decode("eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.aeyJoZWxsbyI6ICJ3b3JsZCJ9.tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8", "secret", algorithms = listOf("HS256"))
            }.message.orEmpty().contains("Invalid payload padding"),
        )

        assertTrue(
            assertFailsWith<DecodeError> {
                jws.decode("eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJoZWxsbyI6ICJ3b3JsZCJ9.aatvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8", "secret", algorithms = listOf("HS256"))
            }.message.orEmpty().contains("Invalid crypto padding"),
        )

        val adequateKey = "a".repeat(32)
        val okToken = jws.encode(payload, adequateKey, algorithm = "HS256")
        val parts = okToken.split(".")
        assertTrue(
            assertFailsWith<DecodeError> {
                jws.decode("${parts[0]}.${parts[1]}.${parts[2]}!!!!", adequateKey, algorithms = listOf("HS256"))
            }.message.orEmpty().contains("Invalid crypto padding"),
        )

        val pad = "=".repeat((4 - parts[2].length % 4) % 4)
        assertTrue(pad.isNotEmpty())
        assertContentEquals(payload, jws.decode("${parts[0]}.${parts[1]}.${parts[2]}$pad", adequateKey, algorithms = listOf("HS256")) as ByteArray)

        val embeddedPadSig = parts[2].substring(0, 2) + "=" + parts[2].substring(2)
        assertTrue(
            assertFailsWith<DecodeError> {
                jws.decode("${parts[0]}.${parts[1]}.$embeddedPadSig", adequateKey, algorithms = listOf("HS256"))
            }.message.orEmpty().contains("Invalid crypto padding"),
        )

        val canonical =
            listOf(
                "Zg" to "f",
                "Zg==" to "f",
                "Zm8=" to "fo",
            )
        for ((seg, expected) in canonical) {
            assertContentEquals(expected.encodeToByteArray(), PyJWS.decodeBase64urlSegment(seg.encodeToByteArray(), "crypto"))
        }
        for (bad in listOf("Zg===", "Zg=", "a", "Z?==", "Zh", "Zh==")) {
            assertFailsWith<DecodeError> {
                PyJWS.decodeBase64urlSegment(bad.encodeToByteArray(), "crypto")
            }
        }
    }

    @Test
    fun testHeadersTypKidDetachedAndCritExtensions() {
        val jws = PyJWS()
        val payload = samplePayload()

        val withKid = jws.encode(payload, key = "secret", algorithm = "HS256", headers = mapOf("kid" to "toomanysecrets"))
        assertEquals("toomanysecrets", jws.getUnverifiedHeader(withKid)["kid"])

        val badKidToken =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6MTIzfQ" +
                ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" +
                ".vs2WY54jfpKP3JGC73Vq5YlMsqM5oTZ1ZydT77SiZSk"
        assertEquals(
            "Key ID header parameter must be a string",
            assertFailsWith<InvalidTokenError> {
                jws.getUnverifiedHeader(badKidToken)
            }.message,
        )

        assertFailsWith<InvalidTokenError> {
            jws.encode(payload, "secret", headers = mapOf("kid" to 123))
        }
        assertFailsWith<InvalidTokenError> {
            jws.encode(payload, "secret", headers = mapOf("kid" to null))
        }

        val emptyTyp = jws.encode(payload, "secret", headers = mapOf("typ" to ""))
        val emptyTypHeader = pyAsStringMap(PyJson.loads(pyBytesDecode(base64urlDecode(emptyTyp.substringBefore(".").encodeToByteArray()))), "hdr")
        assertFalse("typ" in emptyTypHeader)

        val nullTyp = jws.encode(payload, "secret", headers = mapOf("typ" to null))
        val nullTypHeader = pyAsStringMap(PyJson.loads(pyBytesDecode(base64urlDecode(nullTyp.substringBefore(".").encodeToByteArray()))), "hdr")
        assertFalse("typ" in nullTypHeader)

        val detached = jws.encode(payload, "secret", algorithm = "HS256", isPayloadDetached = true)
        assertContentEquals(payload, jws.decode(detached, "secret", algorithms = listOf("HS256"), detachedPayload = payload) as ByteArray)

        val attached = jws.encode(payload, "secret", algorithm = "HS256")
        assertFailsWith<DecodeError> {
            jws.decode(attached, "secret", algorithms = listOf("HS256"), detachedPayload = "different".encodeToByteArray())
        }
        assertFailsWith<DecodeError> {
            jws.decode(detached, "secret", algorithms = listOf("HS256"))
        }

        val headerB64 = base64urlEncode("""{"typ":"JWT","alg":"HS256","b64":false,"crit":["b64"]}""".encodeToByteArray())
        val attackerSeg = "A".repeat(1024).encodeToByteArray()
        val badDetachedSig = PyHmac.new("secret".encodeToByteArray(), pyBytesJoin(".".encodeToByteArray(), listOf(headerB64, payload)), PyHashlib.SHA256).digest()
        val nonEmptyMiddleToken = pyBytesDecode(pyBytesJoin(".".encodeToByteArray(), listOf(headerB64, attackerSeg, base64urlEncode(badDetachedSig))))
        val nonEmptyErr =
            assertFailsWith<DecodeError> {
                jws.decode(nonEmptyMiddleToken, "secret", algorithms = listOf("HS256"), detachedPayload = payload)
            }
        assertTrue(nonEmptyErr.message.orEmpty().contains("Payload segment must be empty"))

        val noCritHeader = base64urlEncode("""{"typ":"JWT","alg":"HS256","b64":false}""".encodeToByteArray())
        val noCritSig = PyHmac.new("secret".encodeToByteArray(), pyBytesJoin(".".encodeToByteArray(), listOf(noCritHeader, payload)), PyHashlib.SHA256).digest()
        val noCritToken = pyBytesDecode(pyBytesJoin(".".encodeToByteArray(), listOf(noCritHeader, ByteArray(0), base64urlEncode(noCritSig))))
        assertFailsWith<InvalidTokenError> {
            jws.decode(noCritToken, "secret", algorithms = listOf("HS256"), detachedPayload = payload)
        }

        val unknownCrit = jws.encode(payload, "secret", algorithm = "HS256", headers = mapOf("crit" to listOf("x-custom-policy"), "x-custom-policy" to "require-mfa"))
        assertTrue(assertFailsWith<InvalidTokenError> { jws.decode(unknownCrit, "secret", algorithms = listOf("HS256")) }.message.orEmpty().contains("Unsupported critical extension"))
        assertTrue(assertFailsWith<InvalidTokenError> { jws.getUnverifiedHeader(unknownCrit) }.message.orEmpty().contains("Unsupported critical extension"))

        assertFailsWith<InvalidTokenError> {
            jws.decode(jws.encode(payload, "secret", headers = mapOf("crit" to emptyList<Any?>())), "secret", algorithms = listOf("HS256"))
        }
        assertFailsWith<InvalidTokenError> {
            jws.decode(jws.encode(payload, "secret", headers = mapOf("crit" to "b64")), "secret", algorithms = listOf("HS256"))
        }
        assertFailsWith<InvalidTokenError> {
            jws.decode(jws.encode(payload, "secret", headers = mapOf("crit" to listOf(123))), "secret", algorithms = listOf("HS256"))
        }
        assertFailsWith<InvalidTokenError> {
            jws.decode(jws.encode(payload, "secret", headers = mapOf("crit" to listOf("b64"))), "secret", algorithms = listOf("HS256"))
        }

        val warned = mutableListOf<String>()
        PyWarnings.catchWarnings(record = true) { recs ->
            jws.decode(detached, "secret", algorithms = listOf("HS256"), detachedPayload = payload, kwargs = mapOf("foo" to "bar"))
            recs.filter { it.warning is RemovedInPyjwt3Warning }.forEach { warned += it.message }
        }
        assertEquals(1, warned.size)
        assertTrue("foo" in warned[0])

        val emptyOctErr =
            assertFailsWith<InvalidKeyError> {
                PyJWK.fromDict(mapOf("kty" to "oct", "k" to "", "kid" to "active", "alg" to "HS256"))
            }
        assertTrue(emptyOctErr.message.orEmpty().contains("must not be empty"))
    }

    // Skipped upstream test_api_jws.py RSA/EC tests (test_encode_with_headers_alg_es256,
    // test_decodes_valid_es384_jws, test_decodes_valid_rs384_jws, test_rsa_related_algorithms,
    // test_ecdsa_related_algorithms) because hasCrypto is false without Python `cryptography`.
}
