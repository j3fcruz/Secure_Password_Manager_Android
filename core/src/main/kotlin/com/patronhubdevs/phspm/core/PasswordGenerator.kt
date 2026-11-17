package com.patronhubdevs.phspm.core

import java.security.SecureRandom
import kotlin.math.ln

data class GeneratorOptions(
    val length: Int = 20,
    val uppercase: Boolean = true,
    val lowercase: Boolean = true,
    val digits: Boolean = true,
    val symbols: Boolean = true,
    /** Characters never to use. */
    val exclude: String = "",
    /** Extra characters offered as their own class. */
    val custom: String = "",
)

data class PassphraseOptions(
    val words: Int = 6,
    val separator: String = "-",
    val capitalize: Boolean = false,
    val appendDigit: Boolean = false,
)

class GeneratorException(message: String) : IllegalArgumentException(message)

/** Password and passphrase generation from a CSPRNG with unbiased (rejection-sampled) selection. */
class PasswordGenerator(private val random: SecureRandom = SecureRandom()) {

    companion object {
        const val UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        const val LOWER = "abcdefghijklmnopqrstuvwxyz"
        const val DIGITS = "0123456789"
        const val SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
        const val MIN_LENGTH = 4
        const val MAX_LENGTH = 128
        const val MIN_WORDS = 3
        const val MAX_WORDS = 12

        /** Character classes that remain after exclusions; empty classes are dropped. */
        fun classes(options: GeneratorOptions): List<String> {
            val excluded = options.exclude.toSet()
            return listOfNotNull(
                UPPER.takeIf { options.uppercase },
                LOWER.takeIf { options.lowercase },
                DIGITS.takeIf { options.digits },
                SYMBOLS.takeIf { options.symbols },
                options.custom.takeIf { it.isNotEmpty() },
            ).map { cls -> cls.toSet().filterNot { it in excluded }.joinToString("") }.filter { it.isNotEmpty() }
        }

        fun alphabet(options: GeneratorOptions): String = classes(options).joinToString("").toSet().joinToString("")

        /** Upper bound on entropy in bits: length x log2(alphabet size). */
        fun passwordEntropyBits(options: GeneratorOptions): Double {
            val size = alphabet(options).length
            return if (size < 2) 0.0 else options.length * ln(size.toDouble()) / ln(2.0)
        }

        val WORDLIST: List<String> by lazy {
            val stream = PasswordGenerator::class.java.getResourceAsStream("/wordlist/eff_large_wordlist.txt")
                ?: throw IllegalStateException("word list resource missing")
            stream.bufferedReader(Charsets.UTF_8).use { r -> r.readLines().map { it.trim() }.filter { it.isNotEmpty() } }
        }
    }

    /** Uniform integer in [0, bound) by rejection sampling; no modulo reduction of an uneven range. */
    fun uniform(bound: Int): Int {
        if (bound <= 0) throw GeneratorException("bound must be positive")
        if (bound == 1) return 0
        val bits = 32 - Integer.numberOfLeadingZeros(bound - 1)
        val mask = if (bits == 32) -1 else (1 shl bits) - 1
        val buffer = ByteArray(4)
        while (true) {
            random.nextBytes(buffer)
            val candidate = (((buffer[0].toInt() and 0xFF) shl 24) or ((buffer[1].toInt() and 0xFF) shl 16) or
                ((buffer[2].toInt() and 0xFF) shl 8) or (buffer[3].toInt() and 0xFF)) and mask
            if (candidate in 0 until bound) return candidate
        }
    }

    /** At least one character from every enabled class, the rest uniform over the whole alphabet, then shuffled. */
    fun generate(options: GeneratorOptions): String {
        if (options.length < MIN_LENGTH || options.length > MAX_LENGTH) throw GeneratorException("length out of range")
        val classes = classes(options)
        if (classes.isEmpty()) throw GeneratorException("no characters available")
        if (options.length < classes.size) throw GeneratorException("length too short for the selected character types")
        val alphabet = alphabet(options)
        val chars = CharArray(options.length)
        classes.forEachIndexed { i, cls -> chars[i] = cls[uniform(cls.length)] }
        for (i in classes.size until chars.size) chars[i] = alphabet[uniform(alphabet.length)]
        for (i in chars.size - 1 downTo 1) {          // Fisher-Yates
            val j = uniform(i + 1)
            val t = chars[i]; chars[i] = chars[j]; chars[j] = t
        }
        return String(chars).also { java.util.Arrays.fill(chars, '\u0000') }
    }

    fun passphrase(options: PassphraseOptions): String {
        if (options.words < MIN_WORDS || options.words > MAX_WORDS) throw GeneratorException("word count out of range")
        val words = (0 until options.words).map {
            val w = WORDLIST[uniform(WORDLIST.size)]
            if (options.capitalize) w.replaceFirstChar { c -> c.uppercaseChar() } else w
        }
        val phrase = words.joinToString(options.separator)
        return if (options.appendDigit) phrase + options.separator + uniform(10) else phrase
    }
}

enum class StrengthLevel { VERY_WEAK, WEAK, FAIR, STRONG, VERY_STRONG }

data class StrengthEstimate(val bits: Double, val level: StrengthLevel, val hints: List<String>)

/**
 * A heuristic estimate for passwords typed by a person. It is guidance, not a guarantee: it cannot know
 * whether a password has appeared in a breach or is guessable from personal information.
 */
object PasswordStrength {
    private val COMMON = setOf(
        "password", "passw0rd", "123456", "12345678", "123456789", "1234567890", "qwerty", "qwertyuiop", "abc123",
        "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon", "111111", "000000", "master", "login",
        "princess", "sunshine", "football", "baseball", "superman", "trustno1", "changeme", "secret",
    )

    fun estimate(password: CharSequence): StrengthEstimate {
        val hints = ArrayList<String>()
        if (password.isEmpty()) return StrengthEstimate(0.0, StrengthLevel.VERY_WEAK, listOf("Enter a password."))
        var pool = 0
        if (password.any { it in 'a'..'z' }) pool += 26
        if (password.any { it in 'A'..'Z' }) pool += 26
        if (password.any { it in '0'..'9' }) pool += 10
        if (password.any { it.code < 0x80 && !it.isLetterOrDigit() }) pool += 33
        if (password.any { it.code >= 0x80 }) pool += 64
        var effectiveLength = 0.0
        for (i in password.indices) {
            val c = password[i]
            val repeat = i > 0 && password[i - 1] == c
            val sequence = i > 0 && (c.code - password[i - 1].code == 1 || password[i - 1].code - c.code == 1)
            effectiveLength += if (repeat || sequence) 0.25 else 1.0
        }
        var bits = effectiveLength * ln(pool.coerceAtLeast(2).toDouble()) / ln(2.0)
        val lower = password.toString().lowercase()
        if (COMMON.any { lower.contains(it) }) {
            bits = minOf(bits, 10.0)
            hints.add("Contains a very common password.")
        }
        if (password.length < 12) hints.add("Use at least 12 characters; a passphrase of several words is easier to remember.")
        if (pool <= 26) hints.add("Mix letters, digits and symbols, or add more words.")
        if (effectiveLength < password.length * 0.7) hints.add("Avoid repeated or sequential characters.")
        val level = when {
            bits < 28 -> StrengthLevel.VERY_WEAK
            bits < 45 -> StrengthLevel.WEAK
            bits < 65 -> StrengthLevel.FAIR
            bits < 90 -> StrengthLevel.STRONG
            else -> StrengthLevel.VERY_STRONG
        }
        return StrengthEstimate(bits, level, hints)
    }
}
