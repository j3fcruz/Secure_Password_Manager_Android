package com.patronhubdevs.phspm.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

internal inline fun <reified T : Throwable> assertThrows(block: () -> Unit): T {
    try {
        block()
    } catch (e: Throwable) {
        if (e is T) return e
        throw AssertionError("expected ${T::class.java.simpleName} but got $e")
    }
    throw AssertionError("expected ${T::class.java.simpleName} but nothing was thrown")
}

class PasswordGeneratorTest {
    private val g = PasswordGenerator()

    @Test fun honoursLengthAndIncludesEveryEnabledClass() {
        repeat(300) {
            val p = g.generate(GeneratorOptions(length = 16))
            assertEquals(16, p.length)
            assertTrue(p.any { it in PasswordGenerator.UPPER }); assertTrue(p.any { it in PasswordGenerator.LOWER })
            assertTrue(p.any { it in PasswordGenerator.DIGITS }); assertTrue(p.any { it in PasswordGenerator.SYMBOLS })
        }
        assertEquals(128, g.generate(GeneratorOptions(length = 128)).length)
        assertEquals(4, g.generate(GeneratorOptions(length = 4)).length)
    }

    @Test fun honoursDisabledClassesExclusionsAndCustomSets() {
        repeat(200) {
            val digitsOnly = g.generate(GeneratorOptions(12, uppercase = false, lowercase = false, symbols = false))
            assertTrue(digitsOnly.all { it in '0'..'9' })
            val excluded = g.generate(GeneratorOptions(40, exclude = "0O1lI!@#"))
            assertFalse(excluded.any { it in "0O1lI!@#" })
            val custom = g.generate(GeneratorOptions(20, uppercase = false, lowercase = false, digits = false, symbols = false, custom = "xyz~"))
            assertTrue(custom.all { it in "xyz~" })
        }
    }

    @Test fun rejectsImpossibleRequests() {
        assertThrows<GeneratorException> { g.generate(GeneratorOptions(3)) }
        assertThrows<GeneratorException> { g.generate(GeneratorOptions(129)) }
        assertThrows<GeneratorException> { g.generate(GeneratorOptions(12, uppercase = false, lowercase = false, digits = false, symbols = false)) }
        assertThrows<GeneratorException> { g.generate(GeneratorOptions(12, lowercase = false, symbols = false, uppercase = false, exclude = "0123456789")) }
        assertThrows<GeneratorException> { g.uniform(0) }
    }

    @Test fun generatedPasswordsDoNotRepeat() {
        val seen = HashSet<String>()
        repeat(2000) { assertTrue(seen.add(g.generate(GeneratorOptions(20)))) }
    }

    /** Chi-square test on a bound that is not a power of two; a modulo-biased sampler over one byte would fail it. */
    @Test fun uniformSelectionIsUnbiased() {
        for (bound in listOf(3, 10, 62, 86, 200)) {
            val n = 200_000
            val counts = IntArray(bound)
            repeat(n) { val x = g.uniform(bound); assertTrue(x in 0 until bound); counts[x]++ }
            val expected = n.toDouble() / bound
            val chi = counts.sumOf { (it - expected) * (it - expected) / expected }
            // Mean of chi-square is (bound-1), standard deviation sqrt(2(bound-1)); allow 6 standard deviations.
            val limit = (bound - 1) + 6 * Math.sqrt(2.0 * (bound - 1))
            assertTrue("chi-square $chi exceeds $limit for bound $bound", chi < limit)
        }
        assertEquals(0, g.uniform(1))
    }

    @Test fun passphraseUsesTheWordList() {
        assertEquals(7776, PasswordGenerator.WORDLIST.size)
        assertEquals(7776, PasswordGenerator.WORDLIST.toSet().size)
        val words = g.passphrase(PassphraseOptions(words = 6, separator = " ")).split(" ")
        assertEquals(6, words.size); assertTrue(words.all { it in PasswordGenerator.WORDLIST })
        val fancy = g.passphrase(PassphraseOptions(words = 4, separator = "_", capitalize = true, appendDigit = true)).split("_")
        assertEquals(5, fancy.size); assertTrue(fancy.last().single().isDigit()); assertTrue(fancy.first()[0].isUpperCase())
        assertThrows<GeneratorException> { g.passphrase(PassphraseOptions(words = 2)) }
    }

    @Test fun entropyAndStrengthEstimates() {
        assertTrue(Math.abs(20 * Math.log(86.0) / Math.log(2.0) - PasswordGenerator.passwordEntropyBits(GeneratorOptions(20))) < 1e-9)
        assertEquals(StrengthLevel.VERY_WEAK, PasswordStrength.estimate("").level)
        assertEquals(StrengthLevel.VERY_WEAK, PasswordStrength.estimate("password123").level)
        assertEquals(StrengthLevel.VERY_WEAK, PasswordStrength.estimate("aaaaaaaaaaaaaaaa").level)
        assertTrue(PasswordStrength.estimate("Tr0ub4dor&3xq").level >= StrengthLevel.FAIR)
        assertTrue(PasswordStrength.estimate(g.generate(GeneratorOptions(24))).level >= StrengthLevel.STRONG)
        assertTrue(PasswordStrength.estimate("correct-horse-battery-staple-wagon").level >= StrengthLevel.STRONG)
    }
}
