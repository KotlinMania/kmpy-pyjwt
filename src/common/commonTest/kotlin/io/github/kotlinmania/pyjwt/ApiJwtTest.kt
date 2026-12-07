// upstream-python-test: pyjwt v2.15.1 tests/test_api_jwt.py
package io.github.kotlinmania.pyjwt

import io.github.kotlinmania.kmpy.lang.PyCalendar
import io.github.kotlinmania.kmpy.lang.PyDatetime
import io.github.kotlinmania.kmpy.lang.PyJson
import io.github.kotlinmania.kmpy.lang.PyTime
import io.github.kotlinmania.kmpy.lang.PyTimedelta
import io.github.kotlinmania.kmpy.lang.PyTimezone
import io.github.kotlinmania.kmpy.lang.PyWarnings
import io.github.kotlinmania.kmpy.lang.pyAsStringMap
import io.github.kotlinmania.kmpy.lang.pyBytesDecode
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ApiJwtTest {
    private fun utcTimestamp(): Long = PyTime.time().toLong()

    private fun samplePayload(): MutableMap<String, Any?> =
        mutableMapOf(
            "iss" to "jeff",
            "exp" to utcTimestamp() + 15L,
            "claim" to "insanity",
        )

    @Test
    fun testOptionsImmutabilityAndDefaults() {
        val jwt = PyJWT()
        val options: MutableMap<String, Any?> = mutableMapOf("verify_signature" to false)
        val token = jwt.encode(mapOf("claim" to "value"), "a".repeat(32), algorithm = "HS256")
        val originalOptions = options.toMap()
        jwt.decode(token, options = options)
        assertEquals(originalOptions, options)

        val expiredOptions: MutableMap<String, Any?> = mutableMapOf("verify_signature" to false)
        val expiredToken = jwt.encode(mapOf("exp" to utcTimestamp() - 1L), "a".repeat(32), algorithm = "HS256")
        jwt.decode(expiredToken, options = expiredOptions)
        expiredOptions["verify_signature"] = true
        assertFailsWith<ExpiredSignatureError> {
            jwt.decode(expiredToken, "a".repeat(32), algorithms = listOf("HS256"), options = expiredOptions)
        }

        val ctorOpts: MutableMap<String, Any?> = mutableMapOf("verify_signature" to false)
        PyJWT(options = ctorOpts)
        assertEquals(mapOf<String, Any?>("verify_signature" to false), ctorOpts)

        val disabled = PyJWT(options = mapOf("verify_signature" to false))
        assertEquals(false, disabled.options["verify_signature"])
        assertEquals(false, disabled.options["strict_aud"])
        assertEquals(false, disabled.options["verify_exp"])
    }

    @Test
    fun testEncodeAndDecodeBasicJwtAndComplete() {
        val jwt = PyJWT()
        val jwk = PyJWK(mapOf("kty" to "oct", "alg" to "HS384", "k" to "c2VjcmV0"))
        val token = jwt.encode(mapOf("hello" to "world"), jwk)
        val completeJwk = jwt.decodeComplete(token, jwk, algorithms = listOf("HS384"))
        val jwkHeader = pyAsStringMap(completeJwk["header"], "header")
        assertEquals("HS384", jwkHeader["alg"])

        val exampleJwt =
            (
                "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9" +
                    ".eyJoZWxsbyI6ICJ3b3JsZCJ9" +
                    ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
            ).encodeToByteArray()
        assertEquals(mapOf<String, Any?>("hello" to "world"), jwt.decode(exampleJwt, "secret", algorithms = listOf("HS256")))

        val complete = jwt.decodeComplete(exampleJwt, "secret", algorithms = listOf("HS256"))
        assertEquals(mapOf<String, Any?>("alg" to "HS256", "typ" to "JWT"), complete["header"])
        assertEquals(mapOf<String, Any?>("hello" to "world"), complete["payload"])
    }

    @Test
    fun testInvalidPayloadAndParameterErrors() {
        val jwt = PyJWT()
        val badPayloadJwt =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aGVsbG8gd29ybGQ.SIr03zM64awWRdPrAM_61QWsZchAtgDV3pphfHPPWkI"
        assertTrue(
            assertFailsWith<DecodeError> {
                jwt.decode(badPayloadJwt, "secret", algorithms = listOf("HS256"))
            }.message.orEmpty().contains("Invalid payload string"),
        )

        val nonMapJwt =
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.MQ.AbcSR3DWum91KOgfKxUHm78rLs_DrrZ1CrDgpUFFzls"
        assertEquals(
            "Invalid payload string: must be a json object",
            assertFailsWith<DecodeError> { jwt.decode(nonMapJwt, "secret", algorithms = listOf("HS256")) }.message,
        )

        val validJwt =
            "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJoZWxsbyI6ICJ3b3JsZCJ9.tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        assertEquals(
            "audience must be a string, iterable or None",
            assertFailsWith<IllegalArgumentException> {
                jwt.decode(validJwt, "secret", audience = 1, algorithms = listOf("HS256"))
            }.message,
        )

        val nonListAud =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJoZWxsbyI6IndvcmxkIiwiYXVkIjoxfQ.Rof08LBSwbm8Z_bhA2N3DFY-utZR1Gi9rbIS5Zthnnc"
        assertEquals(
            "Invalid claim format in token",
            assertFailsWith<InvalidAudienceError> {
                jwt.decode(nonListAud, "secret", audience = "my_audience", algorithms = listOf("HS256"))
            }.message,
        )

        val invalidAudMember =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJoZWxsbyI6IndvcmxkIiwiYXVkIjpbMV19.iQgKpJ8shetwNMIosNXWBPFB057c2BHs-8t1d2CCM2A"
        assertEquals(
            "Invalid claim format in token",
            assertFailsWith<InvalidAudienceError> {
                jwt.decode(invalidAudMember, "secret", audience = "my_audience", algorithms = listOf("HS256"))
            }.message,
        )

        assertFailsWith<IllegalArgumentException> {
            jwt.encode(mapOf("iss" to 123), key = "secret")
        }

        val withTyp = jwt.encode(mapOf("iss" to "https://scim.example.com"), "secret", algorithm = "HS256", headers = mapOf("typ" to "secevent+jwt"))
        val headerObj = pyAsStringMap(PyJson.loads(pyBytesDecode(base64urlDecode(withTyp.substringBefore(".").encodeToByteArray()))), "header")
        assertEquals("secevent+jwt", headerObj["typ"])
    }

    @Test
    fun testExpIatNbfAndDatetimeClaims() {
        val jwt = PyJWT()

        val badExp =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOiJub3QtYW4taW50In0.P65iYgoHtBqB07PMtBSuKNUEIPPPfmjfJG217cEE66s"
        assertTrue(assertFailsWith<DecodeError> { jwt.decode(badExp, "secret", algorithms = listOf("HS256")) }.message.orEmpty().contains("exp"))

        val badIat =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOiJub3QtYW4taW50In0.H1GmcQgSySa5LOKYbzGm--b1OmRbHFkyk8pq811FzZM"
        assertFailsWith<InvalidIssuedAtError> { jwt.decode(badIat, "secret", algorithms = listOf("HS256")) }

        val badNbf =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJuYmYiOiJub3QtYW4taW50In0.c25hldC8G2ZamC8uKpax9sYMTgdZo3cxrmzFHaAAluw"
        assertFailsWith<DecodeError> { jwt.decode(badNbf, "secret", algorithms = listOf("HS256")) }

        val futureIatPayload = samplePayload()
        futureIatPayload["iat"] = utcTimestamp() + 10L
        assertFailsWith<ImmatureSignatureError> {
            jwt.decode(jwt.encode(futureIatPayload, "secret"), "secret", algorithms = listOf("HS256"))
        }

        val strIatPayload = samplePayload()
        strIatPayload["iat"] = "1638202770"
        val decodedStrIat = jwt.decode(jwt.encode(strIatPayload, "secret"), "secret", algorithms = listOf("HS256"))
        assertEquals("1638202770", decodedStrIat["iat"])

        for (claim in listOf("exp", "nbf", "iat")) {
            for (badVal in listOf(listOf(1), mapOf("a" to 1), null, Double.POSITIVE_INFINITY)) {
                val tok = jwt.encode(mapOf(claim to badVal), "secret")
                if (claim == "iat") {
                    val e = assertFailsWith<InvalidIssuedAtError> { jwt.decode(tok, "secret", algorithms = listOf("HS256")) }
                    assertTrue(e.message.orEmpty().contains(claim))
                } else {
                    val e = assertFailsWith<DecodeError> { jwt.decode(tok, "secret", algorithms = listOf("HS256")) }
                    assertTrue(e.message.orEmpty().contains(claim))
                }
            }
        }

        val audNullJwt =
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJhdWQiOm51bGx9.-Peqc-pTugGvrc5C8Bnl0-X1V_5fv-aVb_7y7nGBVvQ"
        assertNull(jwt.decode(audNullJwt, "secret", algorithms = listOf("HS256"))["aud"])

        val currentDt = PyDatetime.now(tz = PyTimezone.UTC)
        val dtPayload = mapOf<String, Any?>("exp" to currentDt, "iat" to currentDt, "nbf" to currentDt)
        val decodedDt = jwt.decode(jwt.encode(dtPayload, "secret"), "secret", leeway = 1, algorithms = listOf("HS256"))
        val expectedEpoch = PyCalendar.timegm(currentDt.utctimetuple())
        assertEquals(expectedEpoch, (decodedDt["exp"] as Number).toLong())
        assertEquals(expectedEpoch, (decodedDt["iat"] as Number).toLong())
        assertEquals(expectedEpoch, (decodedDt["nbf"] as Number).toLong())
    }

    @Test
    fun testExpirationNotBeforeAndLeeway() {
        val jwt = PyJWT()
        val expPayload = samplePayload().also { it["exp"] = utcTimestamp() - 1L }
        val expToken = jwt.encode(expPayload, "secret")
        assertFailsWith<ExpiredSignatureError> { jwt.decode(expToken, "secret", algorithms = listOf("HS256")) }
        jwt.decode(expToken, "secret", algorithms = listOf("HS256"), options = mapOf("verify_exp" to false))
        jwt.decode(expToken, options = mapOf("verify_signature" to false))
        assertFailsWith<ExpiredSignatureError> {
            jwt.decode(expToken, options = mapOf("verify_signature" to false, "verify_exp" to true))
        }

        val nbfPayload = samplePayload().also { it["nbf"] = utcTimestamp() + 10L }
        val nbfToken = jwt.encode(nbfPayload, "secret")
        assertFailsWith<ImmatureSignatureError> { jwt.decode(nbfToken, "secret", algorithms = listOf("HS256")) }
        jwt.decode(nbfToken, "secret", algorithms = listOf("HS256"), options = mapOf("verify_nbf" to false))

        val leewayPayload = samplePayload().also { it["exp"] = utcTimestamp() - 2L }
        val leewayToken = jwt.encode(leewayPayload, "secret")
        for (okLeeway in listOf(5, PyTimedelta(seconds = 5.0))) {
            jwt.decode(leewayToken, "secret", leeway = okLeeway, algorithms = listOf("HS256"))
        }
        for (badLeeway in listOf(1, PyTimedelta(seconds = 1.0))) {
            assertFailsWith<ExpiredSignatureError> {
                jwt.decode(leewayToken, "secret", leeway = badLeeway, algorithms = listOf("HS256"))
            }
        }

        jwt.decode(nbfToken, "secret", leeway = 13, algorithms = listOf("HS256"))
        assertFailsWith<ImmatureSignatureError> {
            jwt.decode(nbfToken, "secret", leeway = 1, algorithms = listOf("HS256"))
        }
    }

    @Test
    fun testAudienceIssuerStrictAudSubJtiRequiredAndWarnings() {
        val jwt = PyJWT()

        val singleAudToken = jwt.encode(mapOf("some" to "payload", "aud" to "urn:me"), "secret")
        jwt.decode(singleAudToken, "secret", audience = "urn:me", algorithms = listOf("HS256"))
        jwt.decode(singleAudToken, "secret", audience = listOf("urn:you", "urn:me"), algorithms = listOf("HS256"))
        assertFailsWith<InvalidAudienceError> { jwt.decode(singleAudToken, "secret", algorithms = listOf("HS256")) }
        assertFailsWith<InvalidAudienceError> {
            jwt.decode(singleAudToken, "secret", audience = listOf("urn:you", "urn:him"), algorithms = listOf("HS256"))
        }
        jwt.decode(singleAudToken, "secret", options = mapOf("verify_aud" to false), algorithms = listOf("HS256"))

        val arrayAudToken = jwt.encode(mapOf("some" to "payload", "aud" to listOf("urn:me", "urn:someone-else")), "secret")
        jwt.decode(arrayAudToken, "secret", audience = "urn:me", algorithms = listOf("HS256"))
        assertFailsWith<InvalidAudienceError> {
            jwt.decode(arrayAudToken, "secret", audience = "urn:me".encodeToByteArray(), algorithms = listOf("HS256"))
        }
        assertFailsWith<InvalidAudienceError> {
            jwt.decode(
                jwt.encode(mapOf("some" to "payload", "aud" to listOf("urn:someone", "urn:other")), "secret"),
                "secret",
                audience = "urn:me",
                algorithms = listOf("HS256"),
            )
        }

        val noAud = jwt.encode(mapOf("some" to "payload"), "secret")
        assertEquals(
            "aud",
            assertFailsWith<MissingRequiredClaimError> {
                jwt.decode(noAud, "secret", audience = "urn:me", algorithms = listOf("HS256"))
            }.claim,
        )
        val nullAud = jwt.encode(mapOf("some" to "payload", "aud" to null), "secret")
        assertEquals(
            "aud",
            assertFailsWith<MissingRequiredClaimError> {
                jwt.decode(nullAud, "secret", audience = "urn:me", algorithms = listOf("HS256"))
            }.claim,
        )

        val issTok = jwt.encode(mapOf("some" to "payload", "iss" to "urn:foo"), "secret")
        jwt.decode(issTok, "secret", issuer = "urn:foo", algorithms = listOf("HS256"))
        jwt.decode(issTok, "secret", issuer = listOf("urn:foo", "urn:bar"), algorithms = listOf("HS256"))
        assertFailsWith<InvalidIssuerError> { jwt.decode(issTok, "secret", issuer = "urn:wrong", algorithms = listOf("HS256")) }
        assertFailsWith<InvalidIssuerError> {
            jwt.decode(issTok, "secret", issuer = listOf("urn:wrong", "urn:bar"), algorithms = listOf("HS256"))
        }
        assertEquals(
            "iss",
            assertFailsWith<MissingRequiredClaimError> {
                jwt.decode(noAud, "secret", issuer = "urn:wrong", algorithms = listOf("HS256"))
            }.claim,
        )

        // strict_aud checks
        val fooAudTok = jwt.encode(mapOf("aud" to "urn:foo"), "secret")
        jwt.decode(fooAudTok, "secret", audience = "urn:foo", options = mapOf("strict_aud" to true), algorithms = listOf("HS256"))
        assertTrue(
            assertFailsWith<InvalidAudienceError> {
                jwt.decode(fooAudTok, "secret", audience = listOf("urn:foo", "urn:bar"), options = mapOf("strict_aud" to true), algorithms = listOf("HS256"))
            }.message.orEmpty().contains("Invalid audience (strict)"),
        )
        assertTrue(
            assertFailsWith<InvalidAudienceError> {
                jwt.decode(fooAudTok, "secret", audience = "urn:bar", options = mapOf("strict_aud" to true), algorithms = listOf("HS256"))
            }.message.orEmpty().contains("Audience doesn't match (strict)"),
        )

        val arrFooTok = jwt.encode(mapOf("aud" to listOf("urn:foo", "urn:bar")), "secret")
        assertTrue(
            assertFailsWith<InvalidAudienceError> {
                jwt.decode(arrFooTok, "secret", audience = "urn:foo", options = mapOf("strict_aud" to true), algorithms = listOf("HS256"))
            }.message.orEmpty().contains("Invalid claim format in token (strict)"),
        )

        // Required claims
        for (req in listOf("exp", "iat", "nbf", "sub", "jti")) {
            val missing =
                assertFailsWith<MissingRequiredClaimError> {
                    jwt.decode(noAud, "secret", options = mapOf("require" to listOf(req)), algorithms = listOf("HS256"))
                }
            assertEquals(req, missing.claim)
        }

        // sub & jti claims
        val subTok = jwt.encode(mapOf("sub" to "user123"), "your-256-bit-secret", algorithm = "HS256")
        assertEquals("user123", jwt.decode(subTok, "your-256-bit-secret", algorithms = listOf("HS256"), subject = "user123")["sub"])
        assertFailsWith<InvalidSubjectError> {
            jwt.decode(subTok, "your-256-bit-secret", algorithms = listOf("HS256"), subject = "user456")
        }
        assertFailsWith<InvalidSubjectError> {
            jwt.decode(jwt.encode(mapOf("sub" to 1224344), "your-256-bit-secret", algorithm = "HS256"), "your-256-bit-secret", algorithms = listOf("HS256"))
        }

        val jtiTok = jwt.encode(mapOf("jti" to "unique-id-456"), "your-256-bit-secret", algorithm = "HS256")
        assertEquals("unique-id-456", jwt.decode(jtiTok, "your-256-bit-secret", algorithms = listOf("HS256"))["jti"])
        assertFailsWith<InvalidJTIError> {
            jwt.decode(jwt.encode(mapOf("jti" to 12223), "your-256-bit-secret", algorithm = "HS256"), "your-256-bit-secret", algorithms = listOf("HS256"))
        }

        // crit unknown extension
        val critToken =
            jwt.encode(
                mapOf("sub" to "attacker", "role" to "admin"),
                "secret",
                algorithm = "HS256",
                headers = mapOf("crit" to listOf("x-custom-policy"), "x-custom-policy" to "require-mfa"),
            )
        assertTrue(
            assertFailsWith<InvalidTokenError> {
                jwt.decode(critToken, "secret", algorithms = listOf("HS256"))
            }.message.orEmpty().contains("Unsupported critical extension"),
        )

        // Deprecated verify & unsupported kwargs warnings
        val sample = jwt.encode(samplePayload(), "secret")
        assertFailsWith<DecodeError> { jwt.decode(sample, "secret") }
        jwt.decode(sample, "secret", options = mapOf("verify_signature" to false))

        val legacyWarn = mutableListOf<String>()
        PyWarnings.catchWarnings(record = true) { recs ->
            jwt.decode(sample, "secret", verify = false, algorithms = listOf("HS256"))
            recs.filter { it.warning !is InsecureKeyLengthWarning }.forEach { legacyWarn += it.message }
        }
        assertFalse(legacyWarn.isEmpty())

        val kwargWarn = mutableListOf<String>()
        PyWarnings.catchWarnings(record = true) { recs ->
            jwt.decode(sample, "secret", algorithms = listOf("HS256"), kwargs = mapOf("foo" to "bar"))
            jwt.decodeComplete(sample, "secret", algorithms = listOf("HS256"), kwargs = mapOf("foo" to "bar"))
            recs.filter { it.warning is RemovedInPyjwt3Warning }.forEach { kwargWarn += it.message }
        }
        assertEquals(2, kwargWarn.size)
        assertTrue(kwargWarn.all { "foo" in it })
    }

    // Skipped upstream test_api_jwt.py tests:
    // - test_decodes_valid_es256_jwt / test_decodes_valid_rs384_jwt (require `cryptography` when hasCrypto is true)
    // - test_decode_payload_recursion_error_throws_decode_error (uses unittest.mock.patch on json.loads)
    // - test_custom_json_encoder (uses Python json.JSONEncoder subclass default() hook)
}
