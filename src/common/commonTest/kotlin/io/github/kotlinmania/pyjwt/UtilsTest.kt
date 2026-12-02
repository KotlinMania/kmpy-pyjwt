// upstream-python-test: pyjwt v2.15.1 tests/test_utils.py
package io.github.kotlinmania.pyjwt

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class UtilsTest {
    @Test
    fun testToBase64urlUint() {
        val validCases =
            listOf(
                0 to "AA".encodeToByteArray(),
                1 to "AQ".encodeToByteArray(),
                255 to "_w".encodeToByteArray(),
                65537 to "AQAB".encodeToByteArray(),
                123456789 to "B1vNFQ".encodeToByteArray(),
            )
        for ((inputVal, expected) in validCases) {
            assertContentEquals(expected, toBase64urlUint(inputVal))
        }
        assertFailsWith<IllegalArgumentException> {
            toBase64urlUint(-1)
        }
    }

    @Test
    fun testFromBase64urlUint() {
        val cases =
            listOf(
                "AA".encodeToByteArray() to 0,
                "AQ".encodeToByteArray() to 1,
                "_w".encodeToByteArray() to 255,
                "AQAB".encodeToByteArray() to 65537,
                "B1vNFQ".encodeToByteArray() to 123456789,
            )
        for ((inputVal, expected) in cases) {
            assertEquals(expected, fromBase64urlUint(inputVal))
        }
    }

    @Test
    fun testForceBytesRaisesErrorOnInvalidObject() {
        assertFailsWith<IllegalArgumentException> {
            forceBytes(emptyMap<Any?, Any?>())
        }
    }

    @Test
    fun testIsSshKey() {
        val formats =
            listOf(
                "ssh-ed25519",
                "ssh-rsa",
                "ssh-dss",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
            )
        for (keyFormat in formats) {
            assertTrue(isSshKey((keyFormat + " any").encodeToByteArray()))
            assertFalse(isSshKey("not a ssh key".encodeToByteArray()))
        }
    }
}
