// upstream-python-test: pyjwt v2.15.1 tests/test_exceptions.py
package io.github.kotlinmania.pyjwt

import kotlin.test.Test
import kotlin.test.assertEquals

class ExceptionsTest {
    @Test
    fun testMissingRequiredClaimErrorHasProperStr() {
        val exc = MissingRequiredClaimError("abc")
        assertEquals("Token is missing the \"abc\" claim", exc.toString())
    }
}
