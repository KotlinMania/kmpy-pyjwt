package io.github.kotlinmania.pyjwt

import io.github.kotlinmania.cryptography.UnsupportedAlgorithm
import io.github.kotlinmania.cryptography.hazmat.primitives.SHA256
import io.github.kotlinmania.cryptography.hazmat.primitives.asymmetric.RSAPublicKey
import io.github.kotlinmania.cryptography.hazmat.primitives.asymmetric.SECP256R1
import io.github.kotlinmania.cryptography.x509.loadPemX509Certificate
import io.github.kotlinmania.kmpy.lang.PyJson
import io.github.kotlinmania.kmpy.lang.pyAsStringMap
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class CryptoAlgorithmsTest {
    @Test
    fun hasCryptoAndDefaultAlgorithmsExposeAsymmetricSuites() {
        assertTrue(hasCrypto)
        val defaults = getDefaultAlgorithms()
        for (alg in listOf("HS256", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES256K", "ES384", "ES512", "EdDSA", "none")) {
            assertTrue(alg in defaults, "Missing default algorithm: $alg")
        }
    }

    @Test
    fun rsaAndRsaPssSignVerifyAndKeyFormats() {
        val payload = mapOf("sub" to "rsa-user", "role" to "admin")
        val certPubKey = loadPemX509Certificate(RSA_CERT_PEM.encodeToByteArray()).publicKey()
        for (alg in listOf("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")) {
            val token = encode(payload = payload, key = RSA_PRIV_PEM, algorithm = alg)
            val fromSsh = decode(jwt = token, key = RSA_SSH_PUB, algorithms = listOf(alg))
            assertEquals("rsa-user", fromSsh["sub"])
            assertEquals("admin", fromSsh["role"])

            val fromCert = decode(jwt = token, key = certPubKey, algorithms = listOf(alg))
            assertEquals("rsa-user", fromCert["sub"])

            assertFailsWith<InvalidAlgorithmError> {
                decode(jwt = token, key = RSA_SSH_PUB, algorithms = listOf("HS256"))
            }
            val secondLast = token[token.length - 2]
            val tampered = token.dropLast(2) + (if (secondLast == 'A') 'B' else 'A') + token.last()
            assertFailsWith<InvalidSignatureError> {
                decode(jwt = tampered, key = RSA_SSH_PUB, algorithms = listOf(alg))
            }
        }

        val rsaAlg = RSAAlgorithm(SHA256::class)
        val pkcs1Pub = rsaAlg.prepareKey(RSA_PKCS1_PUB_PEM)
        assertTrue(pkcs1Pub is RSAPublicKey)
        assertEquals(1024, pkcs1Pub.keySize)
        val lengthWarning = rsaAlg.checkKeyLength(pkcs1Pub)
        assertNotNull(lengthWarning)
        assertTrue("1024 bits" in lengthWarning)
    }

    @Test
    fun rsaJwkRoundTrip() {
        val rsaAlg = getDefaultAlgorithms().getValue("RS256")
        val privKey = rsaAlg.fromJwk(JWK_RSA_PRIV_JSON)
        val pubKey = rsaAlg.fromJwk(JWK_RSA_PUB_JSON)
        val exportedPrivJson = rsaAlg.toJwk(privKey) as String
        val exportedPubMap = pyAsStringMap(rsaAlg.toJwk(pubKey, asDict = true), "jwk")
        assertEquals("RSA", exportedPubMap["kty"])
        assertEquals(listOf("verify"), exportedPubMap["key_ops"])

        val roundTrippedPriv = rsaAlg.fromJwk(exportedPrivJson)
        val roundTrippedPub = rsaAlg.fromJwk(exportedPubMap)
        val token = encode(payload = mapOf("iss" to "bilbo"), key = checkNotNull(roundTrippedPriv), algorithm = "RS256")
        val decoded = decode(jwt = token, key = checkNotNull(roundTrippedPub), algorithms = listOf("RS256"))
        assertEquals("bilbo", decoded["iss"])
    }

    @Test
    fun ecCurvesPemSshAndJwkRoundTrips() {
        val ecPemToken = encode(payload = mapOf("curve" to "P-256"), key = EC_P256_PRIV_PEM, algorithm = "ES256")
        assertEquals("P-256", decode(jwt = ecPemToken, key = EC_P256_PUB_PEM, algorithms = listOf("ES256"))["curve"])
        assertEquals("P-256", decode(jwt = ecPemToken, key = EC_P256_SSH_PUB, algorithms = listOf("ES256"))["curve"])

        val curveCases =
            listOf(
                Triple("ES256", "P-256", JWK_EC_P256_JSON),
                Triple("ES256K", "secp256k1", JWK_EC_SECP256K1_JSON),
                Triple("ES384", "P-384", JWK_EC_P384_JSON),
                Triple("ES512", "P-521", JWK_EC_P521_JSON),
            )
        val defaults = getDefaultAlgorithms()
        for ((algName, expectedCrv, jwkJson) in curveCases) {
            val alg = defaults.getValue(algName)
            val privKey = alg.fromJwk(jwkJson)
            val token = encode(payload = mapOf("crv" to expectedCrv), key = checkNotNull(privKey), algorithm = algName)
            val exportedDict = pyAsStringMap(alg.toJwk(privKey, asDict = true), "jwk")
            assertEquals("EC", exportedDict["kty"])
            assertEquals(expectedCrv, exportedDict["crv"])
            val reloadedPub = alg.fromJwk(exportedDict.filterKeys { it != "d" })
            val decoded = decode(jwt = token, key = checkNotNull(reloadedPub), algorithms = listOf(algName))
            assertEquals(expectedCrv, decoded["crv"])
        }

        // Enforce curve validation when curve does not match algorithm.
        val p256OnlyAlg = ECAlgorithm(SHA256::class, expectedCurve = SECP256R1::class)
        val secp256k1Key = defaults.getValue("ES256K").fromJwk(JWK_EC_SECP256K1_JSON)
        assertFailsWith<InvalidKeyError> {
            p256OnlyAlg.prepareKey(secp256k1Key)
        }
    }

    @Test
    fun okpEd25519AndEd448PemSshAndJwkRoundTrips() {
        val pemToken = encode(payload = mapOf("okp" to "pem-ed25519"), key = ED25519_PRIV_PEM, algorithm = "EdDSA")
        assertEquals("pem-ed25519", decode(jwt = pemToken, key = ED25519_PUB_PEM, algorithms = listOf("EdDSA"))["okp"])

        val sshToken = encode(payload = mapOf("okp" to "ssh-ed25519"), key = ED25519_SSH_PAIR_PRIV_PEM, algorithm = "EdDSA")
        assertEquals("ssh-ed25519", decode(jwt = sshToken, key = ED25519_SSH_PUB, algorithms = listOf("EdDSA"))["okp"])

        val okpAlg = getDefaultAlgorithms().getValue("EdDSA")
        val ed25519PrivKey = okpAlg.fromJwk(JWK_OKP_ED25519_JSON)
        val ed25519Token = encode(payload = mapOf("okp" to "Ed25519"), key = checkNotNull(ed25519PrivKey), algorithm = "EdDSA")
        val exportedJson = okpAlg.toJwk(ed25519PrivKey) as String
        val exportedMap = pyAsStringMap(PyJson.loads(exportedJson), "jwk")
        assertEquals("OKP", exportedMap["kty"])
        assertEquals("Ed25519", exportedMap["crv"])
        val reloadedPub = okpAlg.fromJwk(exportedMap.filterKeys { it != "d" })
        val decoded = decode(jwt = ed25519Token, key = checkNotNull(reloadedPub), algorithms = listOf("EdDSA"))
        assertEquals("Ed25519", decoded["okp"])

        assertFailsWith<UnsupportedAlgorithm> {
            okpAlg.fromJwk(JWK_OKP_ED448_JSON)
        }
    }

    @Test
    fun pyJwkAndHmacKeyConfusionGuards() {
        val rsaJwk = PyJWK.fromJson(JWK_RSA_PRIV_JSON)
        assertEquals("RSA", rsaJwk.keyType)
        assertEquals("RS256", rsaJwk.algorithmName)
        assertEquals("bilbo.baggins@hobbiton.example", rsaJwk.keyId)
        assertEquals("sig", rsaJwk.publicKeyUse)

        val rsaPubJwk = PyJWK.fromJson(JWK_RSA_PUB_JSON)
        val rsaToken = encode(payload = mapOf("sub" to "jwk-rsa"), key = rsaJwk)
        assertEquals("jwk-rsa", decode(jwt = rsaToken, key = rsaPubJwk)["sub"])

        val ecJwk = PyJWK.fromJson(JWK_EC_P256_JSON)
        assertEquals("ES256", ecJwk.algorithmName)
        val ecToken = encode(payload = mapOf("sub" to "jwk-ec"), key = ecJwk)
        assertEquals("jwk-ec", decode(jwt = ecToken, key = ecJwk)["sub"])

        val edJwk = PyJWK.fromJson(JWK_OKP_ED25519_JSON)
        assertEquals("EdDSA", edJwk.algorithmName)
        val edToken = encode(payload = mapOf("sub" to "jwk-ed25519"), key = edJwk)
        assertEquals("jwk-ed25519", decode(jwt = edToken, key = edJwk)["sub"])

        assertFailsWith<UnsupportedAlgorithm> {
            PyJWK.fromJson(JWK_OKP_ED448_JSON)
        }

        val hs256 = HMACAlgorithm(HMACAlgorithm.SHA256)
        assertFailsWith<InvalidKeyError> { hs256.prepareKey(RSA_SSH_PUB) }
        assertFailsWith<InvalidKeyError> { hs256.prepareKey(RSA_CERT_PEM) }
        assertFailsWith<InvalidKeyError> { hs256.prepareKey(JWK_RSA_PUB_JSON) }
    }

    companion object {
        private const val RSA_PRIV_PEM =
            "-----BEGIN RSA PRIVATE KEY-----\n" +
                "MIIEpQIBAAKCAQEA1HgzBfJv2cOjQryCwe8NEelriOTNFWKZUivevUrRhlqcmZJd\n" +
                "CvuCJRr+xCN+OmO8qwgJJR98feNujxVg+J9Ls3/UOA4HcF9nYH6aqVXELAE8Hk/A\n" +
                "Lvxi96ms1DDuAvQGaYZ+lANxlvxeQFOZSbjkz/9mh8aLeGKwqJLp3p+OhUBQpwvA\n" +
                "UAPg82+OUtgTW3nSljjeFr14B8qAneGSc/wl0ni++1SRZUXFSovzcqQOkla3W27r\n" +
                "rLfrD6LXgj/TsDs4vD1PnIm1zcVenKT7TfYI17bsG/O/Wecwz2Nl19pL7gDosNru\n" +
                "F3ogJWNq1Lyn/ijPQnkPLpZHyhvuiycYcI3DiQIDAQABAoIBAQCt9uzwBZ0HVGQs\n" +
                "lGULnUu6SsC9iXlR9TVMTpdFrij4NODb7Tc5cs0QzJWkytrjvB4Se7XhK3KnMLyp\n" +
                "cvu/Fc7J3fRJIVN98t+V5pOD6rGAxlIPD4Vv8z6lQcw8wQNgb6WAaZriXh93XJNf\n" +
                "YBO2hSj0FU5CBZLUsxmqLQBIQ6RR/OUGAvThShouE9K4N0vKB2UPOCu5U+d5zS3W\n" +
                "44Q5uatxYiSHBTYIZDN4u27Nfo5WA+GTvFyeNsO6tNNWlYfRHSBtnm6SZDY/5i4J\n" +
                "fxP2JY0waM81KRvuHTazY571lHM/TTvFDRUX5nvHIu7GToBKahfVLf26NJuTZYXR\n" +
                "5c09GAXBAoGBAO7a9M/dvS6eDhyESYyCjP6w61jD7UYJ1fudaYFrDeqnaQ857Pz4\n" +
                "BcKx3KMmLFiDvuMgnVVj8RToBGfMV0zP7sDnuFRJnWYcOeU8e2sWGbZmWGWzv0SD\n" +
                "+AhppSZThU4mJ8aa/tgsepCHkJnfoX+3wN7S9NfGhM8GDGxTHJwBpxINAoGBAOO4\n" +
                "ZVtn9QEblmCX/Q5ejInl43Y9nRsfTy9lB9Lp1cyWCJ3eep6lzT60K3OZGVOuSgKQ\n" +
                "vZ/aClMCMbqsAAG4fKBjREA6p7k4/qaMApHQum8APCh9WPsKLaavxko8ZDc41kZt\n" +
                "hgKyUs2XOhW/BLjmzqwGryidvOfszDwhH7rNVmRtAoGBALYGdvrSaRHVsbtZtRM3\n" +
                "imuuOCx1Y6U0abZOx9Cw3PIukongAxLlkL5G/XX36WOrQxWkDUK930OnbXQM7ZrD\n" +
                "+5dW/8p8L09Zw2VHKmb5eK7gYA1hZim4yJTgrdL/Y1+jBDz+cagcfWsXZMNfAZxr\n" +
                "VLh628x0pVF/sof67pqVR9UhAoGBAMcQiLoQ9GJVhW1HMBYBnQVnCyJv1gjBo+0g\n" +
                "emhrtVQ0y6+FrtdExVjNEzboXPWD5Hq9oKY+aswJnQM8HH1kkr16SU2EeN437pQU\n" +
                "zKI/PtqN8AjNGp3JVgLioYp/pHOJofbLA10UGcJTMpmT9ELWsVA8P55X1a1AmYDu\n" +
                "y9f2bFE5AoGAdjo95mB0LVYikNPa+NgyDwLotLqrueb9IviMmn6zKHCwiOXReqXD\n" +
                "X9slB8RA15uv56bmN04O//NyVFcgJ2ef169GZHiRFIgIy0Pl8LYkMhCYKKhyqM7g\n" +
                "xN+SqGqDTKDC22j00S7jcvCaa1qadn1qbdfukZ4NXv7E2d/LO0Y2Kkc=\n" +
                "-----END RSA PRIVATE KEY-----"

        private const val RSA_SSH_PUB =
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDUeDMF8m/Zw6NCvILB7w0R6WuI5M0VYplSK969StGGWpyZkl0K+4IlGv7EI346Y7yrCAklH3x9426PFWD4n0uzf9Q4DgdwX2dgfpqpVcQsATweT8Au/GL3qazUMO4C9AZphn6UA3GW/F5AU5lJuOTP/2aHxot4YrCokunen46FQFCnC8BQA+Dzb45S2BNbedKWON4WvXgHyoCd4ZJz/CXSeL77VJFlRcVKi/NypA6SVrdbbuust+sPoteCP9OwOzi8PU+cibXNxV6cpPtN9gjXtuwb879Z5zDPY2XX2kvuAOiw2u4XeiAlY2rUvKf+KM9CeQ8ulkfKG+6LJxhwjcOJ aasmundo@mair.local"

        private const val RSA_CERT_PEM =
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
                "-----END CERTIFICATE-----"

        private const val RSA_PKCS1_PUB_PEM =
            "-----BEGIN RSA PUBLIC KEY-----\n" +
                "MIGHAoGBAOV/0Vl/5VdHcYpnILYzBGWo5JQVzo9wBkbxzjAStcAnTwvv1ZJTMXs6\n" +
                "fjz91f9hiMM4Z/5qNTE/EHlDWxVdj1pyRaQulZPUs0r9qJ02ogRRGLG3jjrzzbzF\n" +
                "yj/pdNBwym0UJYC/Jmn/kMLwGiWI2nfa9vM5SovqZiAy2FD7eOtVAgED\n" +
                "-----END RSA PUBLIC KEY-----"

        private const val JWK_RSA_PRIV_JSON =
            """{"kty":"RSA","kid":"bilbo.baggins@hobbiton.example","use":"sig","n":"n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqVwGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuCLqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5gHdrNP5zw","e":"AQAB","d":"bWUC9B-EFRIo8kpGfh0ZuyGPvMNKvYWNtB_ikiH9k20eT-O1q_I78eiZkpXxXQ0UTEs2LsNRS-8uJbvQ-A1irkwMSMkK1J3XTGgdrhCku9gRldY7sNA_AKZGh-Q661_42rINLRCe8W-nZ34ui_qOfkLnK9QWDDqpaIsA-bMwWWSDFu2MUBYwkHTMEzLYGqOe04noqeq1hExBTHBOBdkMXiuFhUq1BU6l-DqEiWxqg82sXt2h-LMnT3046AOYJoRioz75tSUQfGCshWTBnP5uDjd18kKhyv07lhfSJdrPdM5Plyl21hsFf4L_mHCuoFau7gdsPfHPxxjVOcOpBrQzwQ","p":"3Slxg_DwTXJcb6095RoXygQCAZ5RnAvZlno1yhHtnUex_fp7AZ_9nRaO7HX_-SFfGQeutao2TDjDAWU4Vupk8rw9JR0AzZ0N2fvuIAmr_WCsmGpeNqQnev1T7IyEsnh8UMt-n5CafhkikzhEsrmndH6LxOrvRJlsPp6Zv8bUq0k","q":"uKE2dh-cTf6ERF4k4e_jy78GfPYUIaUyoSSJuBzp3Cubk3OCqs6grT8bR_cu0Dm1MZwWmtdqDyI95HrUeq3MP15vMMON8lHTeZu2lmKvwqW7anV5UzhM1iZ7z4yMkuUwFWoBvyY898EXvRD-hdqRxHlSqAZ192zB3pVFJ0s7pFc","dp":"B8PVvXkvJrj2L-GYQ7v3y9r6Kw5g9SahXBwsWUzp19TVlgI-YV85q1NIb1rxQtD-IsXXR3-TanevuRPRt5OBOdiMGQp8pbt26gljYfKU_E9xn-RULHz0-ed9E9gXLKD4VGngpz-PfQ_q29pk5xWHoJp009Qf1HvChixRX59ehik","dq":"CLDmDGduhylc9o7r84rEUVn7pzQ6PF83Y-iBZx5NT-TpnOZKF1pErAMVeKzFEl41DlHHqqBLSM0W1sOFbwTxYWZDm6sI6og5iTbwQGIC3gnJKbi_7k_vJgGHwHxgPaX2PnvP-zyEkDERuf-ry4c_Z11Cq9AqC2yeL6kdKT1cYF8","qi":"3PiqvXQN0zwMeE-sBvZgi289XP9XCQF3VWqPzMKnIgQp7_Tugo6-NZBKCQsMf3HaEGBjTVJs_jcK8-TRXvaKe-7ZMaQj8VfBdYkssbu0NKDDhjJ-GtiseaDVWt7dcH0cfwxgFUHpQh7FoCrjFJ6h6ZEpMF6xmujs4qMpPz8aaI4"}"""

        private const val JWK_RSA_PUB_JSON =
            """{"kty":"RSA","kid":"bilbo.baggins@hobbiton.example","use":"sig","n":"n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqVwGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuCLqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5gHdrNP5zw","e":"AQAB"}"""

        private const val EC_P256_PRIV_PEM =
            "-----BEGIN PRIVATE KEY-----\n" +
                "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2nninfu2jMHDwAbn\n" +
                "9oERUhRADS6duQaJEadybLaa0YShRANCAAQfMBxRZKUYEdy5/fLdGI2tYj6kTr50\n" +
                "PZPt8jOD23rAR7dhtNpG1ojqopmH0AH5wEXadgk8nLCT4cAPK59Qp9Ek\n" +
                "-----END PRIVATE KEY-----"

        private const val EC_P256_PUB_PEM =
            "-----BEGIN PUBLIC KEY-----\n" +
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHzAcUWSlGBHcuf3y3RiNrWI+pE6+\n" +
                "dD2T7fIzg9t6wEe3YbTaRtaI6qKZh9AB+cBF2nYJPJywk+HADyufUKfRJA==\n" +
                "-----END PUBLIC KEY-----"

        private const val EC_P256_SSH_PUB =
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBB8wHFFkpRgR3Ln98t0Yja1iPqROvnQ9k+3yM4PbesBHt2G02kbWiOqimYfQAfnARdp2CTycsJPhwA8rn1Cn0SQ="

        private const val JWK_EC_P256_JSON =
            """{"kty":"EC","kid":"bilbo.baggins.256@hobbiton.example","crv":"P-256","x":"PTTjIY84aLtaZCxLTrG_d8I0G6YKCV7lg8M4xkKfwQ4","y":"ank6KA34vv24HZLXlChVs85NEGlpg2sbqNmR_BcgyJU","d":"9GJquUJf57a9sev-u8-PoYlIezIPqI_vGpIaiu4zyZk"}"""

        private const val JWK_EC_SECP256K1_JSON =
            """{"kty":"EC","kid":"bilbo.baggins.256k@hobbiton.example","crv":"secp256k1","x":"MLnVyPDPQpNm0KaaO4iEh0i8JItHXJE0NcIe8GK1SYs","y":"7r8d-xF7QAgT5kSRdly6M8xeg4Jz83Gs_CQPQRH65QI","d":"XV7LOlEOANIaSxyil8yE8NPDT5jmVw_HQeCwNDzochQ"}"""

        private const val JWK_EC_P384_JSON =
            """{"kty":"EC","kid":"bilbo.baggins.384@hobbiton.example","crv":"P-384","x":"IDC-5s6FERlbC4Nc_4JhKW8sd51AhixtMdNUtPxhRFP323QY6cwWeIA3leyZhz-J","y":"eovmN9ocANS8IJxDAGSuC1FehTq5ZFLJU7XSPg36zHpv4H2byKGEcCBiwT4sFJsy","d":"xKPj5IXjiHpQpLOgyMGo6lg_DUp738SuXkiugCFMxbGNKTyTprYPfJz42wTOXbtd"}"""

        private const val JWK_EC_P521_JSON =
            """{"kty":"EC","kid":"bilbo.baggins.521@hobbiton.example","crv":"P-521","x":"AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt","y":"AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1","d":"AAhRON2r9cqXX1hg-RoI6R1tX5p2rUAYdmpHZoC1XNM56KtscrX6zbKipQrCW9CGZH3T4ubpnoTKLDYJ_fF3_rJt"}"""

        private const val ED25519_PRIV_PEM =
            "-----BEGIN PRIVATE KEY-----\n" +
                "MC4CAQAwBQYDK2VwBCIEIJb2MBNIWqpJ2zwLlbw8JkHNPIBkFCv/g127aQI7dQ1Q\n" +
                "-----END PRIVATE KEY-----"

        private const val ED25519_PUB_PEM =
            "-----BEGIN PUBLIC KEY-----\n" +
                "MCowBQYDK2VwAyEASmyuOjH4q3bPqsOwf61G4jBH5L2g9kWnCDOp/7IOHKg=\n" +
                "-----END PUBLIC KEY-----"

        private const val ED25519_SSH_PAIR_PRIV_PEM =
            "-----BEGIN PRIVATE KEY-----\n" +
                "MC4CAQAwBQYDK2VwBCIEIBy9N4xfv/9qOiKrxwRKeGfO5ab6lSukKHbuC5vaJ1Mg\n" +
                "-----END PRIVATE KEY-----"

        private const val ED25519_SSH_PUB =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC4pK2dePGgctIAsh0H/tmUrLzx2Vc4Ltc8TN9nfuChG"

        private const val JWK_OKP_ED25519_JSON =
            """{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"""

        private const val JWK_OKP_ED448_JSON =
            """{"kty":"OKP","kid":"sig_ed448_01","crv":"Ed448","use":"sig","x":"kvqP7TzMosCQCpNcW8qY2HmVmpPYUEIGn-sQWQgoWlAZbWpnXpXqAT6yMoYA08pkJm7P_HKZoHwA","d":"Zh5xx0r_0tq39xj-8jGuCwAA6wsDim2ME7cX_iXzqDRgPN8lsZZHu60AO7m31Fa4NtHO07eU63q8","alg":"EdDSA"}"""
    }
}
