// upstream-python-test: pyjwt v2.15.1 tests/test_algorithms.py
package io.github.kotlinmania.pyjwt

import io.github.kotlinmania.kmpy.lang.PyJson
import io.github.kotlinmania.kmpy.lang.PyWarnings
import io.github.kotlinmania.kmpy.lang.pyAsStringMap
import io.github.kotlinmania.kmpy.lang.pyBytesDecode
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val TESTKEY2_RSA_PUB_PEM =
    "-----BEGIN PUBLIC KEY-----\n" +
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1tUH3/0v8fvLensHO1g2\n" +
        "6+U4r7jBg43DVOgqmXAWQa8ArAb4NfTrsYX8YkVhZZYwuLmKczRj0GhXUVY9iDbT\n" +
        "sIGmgG+ySj6eiREz5VLqofFkAvRZ6y7yNv8PIGgXEhQTiDDNIkHGaFNMvn/eZ54H\n" +
        "is70pdTjR5Ko+/y/wg71df1nb/5KwttSvy0YsTu/XpkduonPruYfAVRG3HK+3GZd\n" +
        "xTygLcdamwe9jj+kjxtXRlrXVMQiXGFSU8U6bjafWnQiQ9XzjxvygBt0ZD0kRorr\n" +
        "p74XGyQY5ThkN8DlpJbTTFsxOnBUAQz4zhohjobIGBRimi5yVlyLOwTlpaKGFC7O\n" +
        "7wIDAQAB\n" +
        "-----END PUBLIC KEY-----\n"

private const val TESTKEY_PKCS1_PUB_PEM =
    "-----BEGIN RSA PUBLIC KEY-----\n" +
        "MIGHAoGBAOV/0Vl/5VdHcYpnILYzBGWo5JQVzo9wBkbxzjAStcAnTwvv1ZJTMXs6\n" +
        "fjz91f9hiMM4Z/5qNTE/EHlDWxVdj1pyRaQulZPUs0r9qJ02ogRRGLG3jjrzzbzF\n" +
        "yj/pdNBwym0UJYC/Jmn/kMLwGiWI2nfa9vM5SovqZiAy2FD7eOtVAgED\n" +
        "-----END RSA PUBLIC KEY-----\n"

private const val TESTKEY_RSA_PUB_SSH =
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDUeDMF8m/Zw6NCvILB7w0R6WuI" +
        "5M0VYplSK969StGGWpyZkl0K+4IlGv7EI346Y7yrCAklH3x9426PFWD4n0uzf9Q4" +
        "DgdwX2dgfpqpVcQsATweT8Au/GL3qazUMO4C9AZphn6UA3GW/F5AU5lJuOTP/2aH" +
        "xot4YrCokunen46FQFCnC8BQA+Dzb45S2BNbedKWON4WvXgHyoCd4ZJz/CXSeL77" +
        "VJFlRcVKi/NypA6SVrdbbuust+sPoteCP9OwOzi8PU+cibXNxV6cpPtN9gjXtuwb" +
        "879Z5zDPY2XX2kvuAOiw2u4XeiAlY2rUvKf+KM9CeQ8ulkfKG+6LJxhwjcOJ " +
        "aasmundo@mair.local\n"

private const val TESTKEY_RSA_CER =
    "-----BEGIN CERTIFICATE-----\n" +
        "MIIDhTCCAm2gAwIBAgIJANE4sir3EkX8MA0GCSqGSIb3DQEBCwUAMFkxCzAJBgNV\n" +
        "BAYTAlVTMQ4wDAYDVQQIDAVUZXhhczEPMA0GA1UEBwwGQXVzdGluMQ4wDAYDVQQK\n" +
        "DAVQeUpXVDEZMBcGA1UECwwQVGVzdCBDZXJ0aWZpY2F0ZTAeFw0xNTAzMTgwMTE2\n" +
        "MTRaFw0xODAzMTcwMTE2MTRaMFkxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhh\n" +
        "czEPMA0GA1UEBwwGQXVzdGluMQ4wDAYDVQQKDAVQeUpXVDEZMBcGA1UECwwQVGVz\n" +
        "dCBDZXJ0aWZpY2F0ZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANR4\n" +
        "MwXyb9nDo0K8gsHvDRHpa4jkzRVimVIr3r1K0YZanJmSXQr7giUa/sQjfjpjvKsI\n" +
        "CSUffH3jbo8VYPifS7N/1DgOB3BfZ2B+mqlVxCwBPB5PwC78YveprNQw7gL0BmmG\n" +
        "fpQDcZb8XkBTmUm45M//ZofGi3hisKiS6d6fjoVAUKcLwFAD4PNvjlLYE1t50pY4\n" +
        "3ha9eAfKgJ3hknP8JdJ4vvtUkWVFxUqL83KkDpJWt1tu66y36w+i14I/07A7OLw9\n" +
        "T5yJtc3FXpyk+032CNe27Bvzv1nnMM9jZdfaS+4A6LDa7hd6ICVjatS8p/4oz0J5\n" +
        "Dy6WR8ob7osnGHCNw4kCAwEAAaNQME4wHQYDVR0OBBYEFDR6fVdFxZED6YMmD62W\n" +
        "LlBW+qEBMB8GA1UdIwQYMBaAFDR6fVdFxZED6YMmD62WLlBW+qEBMAwGA1UdEwQF\n" +
        "MAMBAf8wDQYJKoZIhvcNAQELBQADggEBAFwDNwm+lU/kGfWwiWM0Lv2aosXotoiG\n" +
        "TsBSWIn2iYphq0vzlgChcNocN9zkaOz3zc9pcREP6lyqHpE0OEbNucHHDdU1L2he\n" +
        "lLFOLOmkpP5fyPDXs9nKYhO8ygMByEonHm3K/VvCgrsSgJ3JuxMLUxnE55jQXGWV\n" +
        "OqYQNo2J5h93Zd2HTTe19jCz+bbWnRBP5VvLAAAo5YSmk3iroWSPWAKkWOOecJ2Q\n" +
        "/xnRyuWERsfvZiF/m9q7yDJ55LXVVm3Rufmy76SoTnJ2acap+XQNXBH/AxayeLUS\n" +
        "OYmHWH61dUcsQtwXYHYRB8TTtMIwUCXGmthXkDJydEfrGcD0y6APIh8=\n" +
        "-----END CERTIFICATE-----\n"

private const val JWK_HMAC_JSON =
    """{"kty":"oct","kid":"018c0ae5-4d9b-471b-bfd6-eef314bc7037",""" +
        """"use":"sig","alg":"HS256","k":"hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg"}"""

private const val JWK_RSA_PUB_JSON =
    """{"kty":"RSA","kid":"bilbo.baggins@hobbiton.example","use":"sig",""" +
        """"n":"n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT-O-XV2jRojdNhxJWTDvNd7nq""" +
        """Q0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqVwGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBor""" +
        """daZ6Aj-oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzw""" +
        """OHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuCLqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUk""" +
        """Rz5iaiQkqgc5gHdrNP5zw","e":"AQAB"}"""

private const val JWK_EC_PUB_JSON =
    """{"kty":"EC","kid":"bilbo.baggins.256@hobbiton.example","crv":"P-256",""" +
        """"x":"PTTjIY84aLtaZCxLTrG_d8I0G6YKCV7lg8M4xkKfwQ4",""" +
        """"y":"ank6KA34vv24HZLXlChVs85NEGlpg2sbqNmR_BcgyJU"}"""

private const val JWK_OKP_PUB_JSON =
    """{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"""

class AlgorithmsTest {
    @Test
    fun testCheckCryptoKeyTypeShouldFailWhenNotUsingCrypto() {
        val algo = NoneAlgorithm()
        assertFailsWith<IllegalArgumentException> {
            algo.checkCryptoKeyType("key")
        }
    }

    @Test
    fun testNoneAlgorithmShouldThrowExceptionIfKeyIsNotNone() {
        val algo = NoneAlgorithm()
        assertFailsWith<InvalidKeyError> {
            algo.prepareKey("123")
        }
    }

    @Test
    fun testNoneAlgorithmShouldThrowExceptionOnToJwk() {
        val algo = NoneAlgorithm()
        assertFailsWith<NotImplementedError> {
            algo.toJwk("dummy")
        }
    }

    @Test
    fun testNoneAlgorithmShouldThrowExceptionOnFromJwk() {
        val algo = NoneAlgorithm()
        assertFailsWith<NotImplementedError> {
            algo.fromJwk(emptyMap<String, Any?>())
        }
    }

    @Test
    fun testHmacShouldRejectNonstringKey() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val exc =
            assertFailsWith<IllegalArgumentException> {
                algo.prepareKey(Any())
            }
        assertEquals("Expected a string or bytes value", exc.message)
    }

    @Test
    fun testHmacShouldAcceptUnicodeKey() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        assertContentEquals("awesome".encodeToByteArray(), algo.prepareKey("awesome"))
    }

    @Test
    fun testHmacShouldThrowExceptionOnAsymmetricKeyFiles() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val asymmetricKeys =
            listOf(
                TESTKEY2_RSA_PUB_PEM,
                TESTKEY_PKCS1_PUB_PEM,
                TESTKEY_RSA_CER,
                TESTKEY_RSA_PUB_SSH,
            )
        for (keyText in asymmetricKeys) {
            assertFailsWith<InvalidKeyError> {
                algo.prepareKey(keyText)
            }
        }
    }

    @Test
    fun testHmacShouldRejectLoaderAcceptedPemMutations() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val base = TESTKEY2_RSA_PUB_PEM.encodeToByteArray()
        val mutatedKeys =
            listOf(
                TESTKEY2_RSA_PUB_PEM.replace("-----END", "\t-----END").encodeToByteArray(),
                TESTKEY2_RSA_PUB_PEM.replace("\n", "\r").encodeToByteArray(),
                TESTKEY2_RSA_PUB_PEM.replace("\n", "").encodeToByteArray(),
            )
        assertTrue(base.isNotEmpty())
        for (mutated in mutatedKeys) {
            assertFailsWith<InvalidKeyError> {
                algo.prepareKey(mutated)
            }
        }
    }

    @Test
    fun testHmacShouldAcceptIncompletePemMarker() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val key = "-----BEGIN PUBLIC KEY-----".repeat(200).encodeToByteArray()
        assertContentEquals(key, algo.prepareKey(key))
    }

    @Test
    fun testHmacShouldRejectALaterPemBlock() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val key = ("-----BEGIN PUBLIC KEY-----" + TESTKEY2_RSA_PUB_PEM).encodeToByteArray()
        assertFailsWith<InvalidKeyError> {
            algo.prepareKey(key)
        }
    }

    @Test
    fun testHmacShouldRejectAPemBlockAfterAnOverlappingEndMarker() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val key = ("-----END CERTIFICATE" + TESTKEY2_RSA_PUB_PEM).encodeToByteArray()
        assertFailsWith<InvalidKeyError> {
            algo.prepareKey(key)
        }
    }

    @Test
    fun testHmacJwkShouldParseAndVerify() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val key = algo.fromJwk(JWK_HMAC_JSON)
        val signature = algo.sign("Hello World!".encodeToByteArray(), key)
        assertTrue(algo.verify("Hello World!".encodeToByteArray(), key, signature))
    }

    @Test
    fun testHmacToJwkReturnsCorrectValues() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val dictKey = algo.toJwk("secret", asDict = true)
        val jsonKey = PyJson.loads(algo.toJwk("secret", asDict = false) as String)
        val expected = mapOf("kty" to "oct", "k" to "c2VjcmV0")
        assertEquals(expected, dictKey)
        assertEquals(expected, jsonKey)
    }

    @Test
    fun testHmacFromJwkShouldRaiseExceptionIfNotHmacKey() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        assertFailsWith<InvalidKeyError> {
            algo.fromJwk(JWK_RSA_PUB_JSON)
        }
    }

    @Test
    fun testHmacFromJwkShouldRaiseExceptionIfEmptyJson() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        assertFailsWith<InvalidKeyError> {
            algo.fromJwk("")
        }
    }

    @Test
    fun testHmacFromJwkShouldRejectEmptyKey() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val exc =
            assertFailsWith<InvalidKeyError> {
                algo.fromJwk(mapOf("kty" to "oct", "k" to ""))
            }
        assertTrue(exc.message.orEmpty().contains("must not be empty"))
    }

    @Test
    fun testHmacPrepareKeyRejectsEmptyKey() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        for (emptyKey in listOf("", ByteArray(0))) {
            val exc =
                assertFailsWith<InvalidKeyError> {
                    algo.prepareKey(emptyKey)
                }
            assertTrue(exc.message.orEmpty().contains("must not be empty"))
        }
    }

    @Test
    fun testHmacPrepareKeyRejectsJwkJson() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val jwks = listOf(JWK_RSA_PUB_JSON, JWK_EC_PUB_JSON, JWK_OKP_PUB_JSON, JWK_HMAC_JSON)
        for (jwkText in jwks) {
            val exc =
                assertFailsWith<InvalidKeyError> {
                    algo.prepareKey(jwkText)
                }
            assertTrue(exc.message.orEmpty().contains("looks like a JWK"))
        }
    }

    @Test
    fun testHmacPrepareKeyRejectsPublicJwkContainers() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val publicJwk = pyAsStringMap(PyJson.loads(JWK_RSA_PUB_JSON), "jwk")
        val bomBytes = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())
        val jwksJson = PyJson.dumps(mapOf("keys" to listOf(publicJwk)))
        val containers: List<Any> =
            listOf(
                jwksJson,
                PyJson.dumps(listOf(publicJwk)),
                PyJson.dumps(listOf(listOf(publicJwk))),
                bomBytes + jwksJson.encodeToByteArray(),
            )
        for (key in containers) {
            val exc =
                assertFailsWith<InvalidKeyError> {
                    algo.prepareKey(key)
                }
            assertTrue(exc.message.orEmpty().contains("looks like a JWK"))
        }
    }

    @Test
    fun testHmacPrepareKeyRejectsDeepPublicJwkArray() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val depth = 1100
        val key = ("[".repeat(depth) + """{"kty":"RSA"}""" + "]".repeat(depth)).encodeToByteArray()
        val exc =
            assertFailsWith<InvalidKeyError> {
                algo.prepareKey(key)
            }
        assertTrue(exc.message.orEmpty().contains("looks like a JWK"))
    }

    @Test
    fun testHmacPrepareKeyRejectsDeepPublicJwkArrayWithEscapedKty() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val depth = 1100
        val key = ("[".repeat(depth) + """{"\u006bty":"RSA"}""" + "]".repeat(depth)).encodeToByteArray()
        val exc =
            assertFailsWith<InvalidKeyError> {
                algo.prepareKey(key)
            }
        assertTrue(exc.message.orEmpty().contains("looks like a JWK"))
    }

    @Test
    fun testHmacPrepareKeyAcceptsDeepArraySecretWithKtyString() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val depth = 1100
        val key = ("""["kty",""" + "[".repeat(depth) + "0" + "]".repeat(depth) + "]").encodeToByteArray()
        assertContentEquals(key, algo.prepareKey(key))
    }

    @Test
    fun testHmacPrepareKeyRejectsBomPrefixedJwkJson() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val bom = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())
        val exc =
            assertFailsWith<InvalidKeyError> {
                algo.prepareKey(bom + (" \n" + JWK_RSA_PUB_JSON).encodeToByteArray())
            }
        assertTrue(exc.message.orEmpty().contains("looks like a JWK"))
    }

    @Test
    fun testHmacPrepareKeyAcceptsJsonWithoutKty() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val key = algo.prepareKey("""{"this": "is just a json-shaped secret"}""")
        assertContentEquals("""{"this": "is just a json-shaped secret"}""".encodeToByteArray(), key)
    }

    @Test
    fun testHmacPrepareKeyAcceptsDeepNonJwkBytes() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val key = ("[".repeat(1100) + "0" + "]".repeat(1100)).encodeToByteArray()
        assertContentEquals(key, algo.prepareKey(key))
    }

    @Test
    fun testHmacPrepareKeyRejectsDeepJwkObject() {
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val key = ("""{"kty":"RSA","nested":""" + "[".repeat(1100) + "0" + "]".repeat(1100) + "}").encodeToByteArray()
        val exc =
            assertFailsWith<InvalidKeyError> {
                algo.prepareKey(key)
            }
        assertTrue(exc.message.orEmpty().contains("looks like a JWK"))
    }

    // Skipped upstream test_algorithms.py cases requiring Python `cryptography`:
    // RSA/RSAPSS/EC/OKP/X509 DER & PEM tests are gated on hasCrypto == true.

    @Test
    fun testRfc7520HmacVerifyShouldReturnTrueForTestVector() {
        val signingInput =
            (
                "eyJhbGciOiJIUzI1NiIsImtpZCI6IjAxOGMwYWU1LTRkOWItNDcxYi1iZmQ2LWVlZ" +
                    "jMxNGJjNzAzNyJ9.SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ" +
                    "29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIG" +
                    "lmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmc" +
                    "gd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4"
            ).encodeToByteArray()
        val signature = base64urlDecode("s0h6KThzkfBBBkLspW1h84VsJZFTsPPqMDA7g1Md7p0".encodeToByteArray())
        val algo = HMACAlgorithm(HMACAlgorithm.SHA256)
        val key = algo.prepareKey(algo.fromJwk(JWK_HMAC_JSON))
        assertTrue(algo.verify(signingInput, key, signature))
    }

    @Test
    fun testKeyLengthValidationHmac() {
        val sha256 = HMACAlgorithm(HMACAlgorithm.SHA256)
        val msg256 = sha256.checkKeyLength(sha256.prepareKey("short".encodeToByteArray()))
        assertNotNull(msg256)
        assertTrue("below" in msg256)
        assertTrue("32" in msg256)

        val sha384 = HMACAlgorithm(HMACAlgorithm.SHA384)
        val msg384 = sha384.checkKeyLength(sha384.prepareKey("a".repeat(47).encodeToByteArray()))
        assertNotNull(msg384)
        assertTrue("48" in msg384)

        val sha512 = HMACAlgorithm(HMACAlgorithm.SHA512)
        val msg512 = sha512.checkKeyLength(sha512.prepareKey("a".repeat(63).encodeToByteArray()))
        assertNotNull(msg512)
        assertTrue("64" in msg512)

        assertNull(sha256.checkKeyLength(sha256.prepareKey("a".repeat(32).encodeToByteArray())))
        assertNull(sha512.checkKeyLength(sha512.prepareKey("a".repeat(128).encodeToByteArray())))
        assertNull(sha384.checkKeyLength(sha384.prepareKey("a".repeat(48).encodeToByteArray())))
        assertNull(sha512.checkKeyLength(sha512.prepareKey("a".repeat(64).encodeToByteArray())))
    }

    @Test
    fun testPyJwsAndPyJwtShortHmacKeyWarningsAndEnforcement() {
        val jws = PyJWS()
        val recordedJws = mutableListOf<String>()
        PyWarnings.catchWarnings(record = true) { recs ->
            jws.encode("""{"test":"payload"}""".encodeToByteArray(), "short".encodeToByteArray(), algorithm = "HS256")
            recs.forEach { recordedJws += it.message }
        }
        assertTrue(recordedJws.any { "below" in it })

        val jwsStrict = PyJWS(options = mapOf("enforce_minimum_key_length" to true))
        assertFailsWith<InvalidKeyError> {
            jwsStrict.encode("""{"test":"payload"}""".encodeToByteArray(), "short".encodeToByteArray(), algorithm = "HS256")
        }

        val noWarns = mutableListOf<String>()
        PyWarnings.catchWarnings(record = true) { recs ->
            jws.encode("""{"test":"payload"}""".encodeToByteArray(), "a".repeat(32).encodeToByteArray(), algorithm = "HS256")
            recs.forEach { noWarns += it.message }
        }
        assertTrue(noWarns.isEmpty())

        val jwtStrict = PyJWT(options = mapOf("enforce_minimum_key_length" to true))
        val shortJwtErr =
            assertFailsWith<InvalidKeyError> {
                jwtStrict.encode(mapOf("hello" to "world"), "short", algorithm = "HS256")
            }
        assertTrue(shortJwtErr.message.orEmpty().contains("below"))

        val adequateKey = "a".repeat(32)
        val token = encode(mapOf("hello" to "world"), adequateKey, algorithm = "HS256")
        assertEquals(mapOf<String, Any?>("hello" to "world"), jwtStrict.decode(token, adequateKey, algorithms = listOf("HS256")))
        assertFailsWith<InvalidKeyError> {
            jwtStrict.decode(token, "short", algorithms = listOf("HS256"))
        }
        assertFailsWith<InvalidKeyError> {
            decode(
                token,
                "short",
                algorithms = listOf("HS256"),
                options = mapOf("enforce_minimum_key_length" to true),
            )
        }
        val decodedGlobal = decode(token, adequateKey, algorithms = listOf("HS256"))
        assertEquals("world", decodedGlobal["hello"])
    }

    @Test
    fun testComputeHashDigestViaPyBytesDecodeHelperUsed() {
        val encoded = base64urlEncode("hello".encodeToByteArray())
        assertEquals("aGVsbG8", pyBytesDecode(encoded))
    }
}
