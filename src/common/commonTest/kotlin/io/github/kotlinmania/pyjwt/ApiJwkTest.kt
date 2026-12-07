// upstream-python-test: pyjwt v2.15.1 tests/test_api_jwk.py
package io.github.kotlinmania.pyjwt

import io.github.kotlinmania.kmpy.lang.PyHashlib
import io.github.kotlinmania.kmpy.lang.PyJson
import io.github.kotlinmania.kmpy.lang.pyAsStringMap
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val TEST_JWK_HMAC_JSON =
    """{"kty":"oct","kid":"018c0ae5-4d9b-471b-bfd6-eef314bc7037",""" +
        """"use":"sig","alg":"HS256","k":"hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg"}"""

class ApiJwkTest {
    @Test
    fun testShouldLoadKeyHmacFromDictAndJson() {
        val keyData = pyAsStringMap(PyJson.loads(TEST_JWK_HMAC_JSON), "jwk")
        val jwk = PyJWK.fromDict(keyData)

        assertEquals("oct", jwk.keyType)
        assertEquals("018c0ae5-4d9b-471b-bfd6-eef314bc7037", jwk.keyId)
        assertEquals("sig", jwk.publicKeyUse)
        assertTrue(jwk.Algorithm is HMACAlgorithm)
        assertEquals(HMACAlgorithm.SHA256, (jwk.Algorithm as HMACAlgorithm).hashAlg)
        assertEquals("HS256", jwk.algorithmName)

        val jwkFromJson = PyJWK.fromJson(TEST_JWK_HMAC_JSON)
        assertEquals("oct", jwkFromJson.keyType)
        assertEquals("HS256", jwkFromJson.algorithmName)
    }

    @Test
    fun testShouldLoadKeyHmacWithoutAlgFromDict() {
        val keyData = pyAsStringMap(PyJson.loads(TEST_JWK_HMAC_JSON), "jwk").toMutableMap()
        keyData.remove("alg")
        val jwk = PyJWK.fromDict(keyData)

        assertEquals("oct", jwk.keyType)
        assertTrue(jwk.Algorithm is HMACAlgorithm)
        assertEquals(PyHashlib.SHA256, (jwk.Algorithm as HMACAlgorithm).hashAlg)
        assertEquals("HS256", jwk.algorithmName)
    }

    @Test
    fun testMissingCryptoLibraryRaisesMissingCryptographyError() {
        val err =
            assertFailsWith<MissingCryptographyError> {
                PyJWK(mapOf("kty" to "dummy"), algorithm = "RS256")
            }
        assertTrue(err.message.orEmpty().contains("cryptography"))
        val asPyJwkError: PyJWKError = err
        assertNotNull(asPyJwkError)
    }

    // Note: upstream RSA/EC/OKP PyJWK tests are skipped because hasCrypto is false without Python `cryptography`.

    @Test
    fun testPyJwkSetLoadAndIndexAndIterWithOctKeys() {
        val keyData = pyAsStringMap(PyJson.loads(TEST_JWK_HMAC_JSON), "jwk")
        val jwkSet = PyJWKSet.fromDict(mapOf("keys" to listOf(keyData)))
        assertEquals(1, jwkSet.keys.size)
        val first = jwkSet.keys[0]
        assertEquals(first, jwkSet["018c0ae5-4d9b-471b-bfd6-eef314bc7037"])
        assertEquals(jwkSet.keys, Iterable { jwkSet.iterator() }.toList())

        assertFailsWith<NoSuchElementException> {
            jwkSet["this-kid-does-not-exist"]
        }

        val fromJson = PyJWKSet.fromJson("""{"keys":[$TEST_JWK_HMAC_JSON]}""")
        assertEquals(1, fromJson.keys.size)
    }

    @Test
    fun testPyJwkSetSkipsNonObjectsAndRejectsEmptyOrInvalidKeys() {
        val keyData = pyAsStringMap(PyJson.loads(TEST_JWK_HMAC_JSON), "jwk")
        val keyset = PyJWKSet.fromDict(mapOf("keys" to listOf(null, "nope", 7, keyData)))
        assertEquals(1, keyset.keys.size)

        assertFailsWith<PyJWKSetError> {
            PyJWKSet.fromDict(mapOf("keys" to listOf(null)))
        }
        val emptyErr =
            assertFailsWith<PyJWKSetError> {
                PyJWKSet(emptyList())
            }
        assertEquals("The JWK Set did not contain any keys", emptyErr.message)

        // Upstream test_invalid_keys_list (PyJWKSet(keys="string")) is enforced at compile time by List<Map<String, Any?>>.

        assertFailsWith<MissingCryptographyError> {
            PyJWKSet(keys = listOf(mapOf("kty" to "RSA")))
        }
    }

    @Test
    fun testJwkSetCacheStoresAndExpires() {
        val keyData = pyAsStringMap(PyJson.loads(TEST_JWK_HMAC_JSON), "jwk")
        val jwkSet = PyJWKSet.fromDict(mapOf("keys" to listOf(keyData)))

        val cache = JWKSetCache(lifespan = 300.0)
        assertNull(cache.get())
        cache.put(jwkSet)
        val cached = cache.get()
        assertNotNull(cached)
        assertEquals(1, cached.keys.size)
        cache.put(null)
        assertNull(cache.get())

        val invalidErr =
            assertFailsWith<PyJWKSetError> {
                cache.put("not a jwk set")
            }
        assertEquals("Invalid JWK Set value", invalidErr.message)

        val neverExpires = JWKSetCache(lifespan = -1.0)
        neverExpires.put(jwkSet)
        assertFalse(neverExpires.isExpired())
        assertNotNull(neverExpires.get())

        val immediateExpiry = JWKSetCache(lifespan = -0.001)
        immediateExpiry.put(jwkSet)
        assertNull(immediateExpiry.get())
    }
}
