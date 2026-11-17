package com.patronhubdevs.phv.cbor

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * The CBOR subset PHV payloads are allowed to use (RFC 8949, deterministic encoding, section 4.2.1):
 * integers in the signed 64-bit range, byte strings, UTF-8 text strings, arrays, maps keyed by unsigned
 * integers or text, booleans and null. No tags, floats, indefinite lengths or other simple values.
 */
sealed class Cbor {
    data class Int(val value: Long) : Cbor()
    class Bytes(val value: ByteArray) : Cbor() {
        override fun equals(other: Any?) = other is Bytes && value.contentEquals(other.value)
        override fun hashCode() = value.contentHashCode()
    }
    data class Text(val value: String) : Cbor()
    data class Arr(val items: List<Cbor>) : Cbor()
    data class Map(val entries: List<Pair<Cbor, Cbor>>) : Cbor() {
        operator fun get(key: Long): Cbor? = entries.firstOrNull { (k, _) -> k is Int && k.value == key }?.second
    }
    data class Bool(val value: Boolean) : Cbor()
    object Null : Cbor()
}

class CborException(message: String) : Exception(message)

data class CborLimits(
    val maxDepth: kotlin.Int = 16,
    val maxItems: kotlin.Int = 4_000_000,
    val maxStringBytes: kotlin.Int = 64 * 1024 * 1024,
)

object CborEncoder {
    fun encode(value: Cbor): ByteArray = ByteArrayOutputStream().also { write(it, value) }.toByteArray()

    private fun write(out: ByteArrayOutputStream, value: Cbor) {
        when (value) {
            is Cbor.Int -> if (value.value >= 0) head(out, 0, value.value) else head(out, 1, -1 - value.value)
            is Cbor.Bytes -> { head(out, 2, value.value.size.toLong()); out.write(value.value) }
            is Cbor.Text -> {
                val utf8 = value.value.toByteArray(Charsets.UTF_8)
                head(out, 3, utf8.size.toLong()); out.write(utf8)
            }
            is Cbor.Arr -> { head(out, 4, value.items.size.toLong()); value.items.forEach { write(out, it) } }
            is Cbor.Map -> {
                val encoded = value.entries.map { (k, v) ->
                    if (k !is Cbor.Int && k !is Cbor.Text) throw CborException("unsupported map key type")
                    if (k is Cbor.Int && k.value < 0) throw CborException("negative map key")
                    encode(k) to v
                }.sortedWith { a, b -> compareBytes(a.first, b.first) }
                for (i in 1 until encoded.size) {
                    if (compareBytes(encoded[i - 1].first, encoded[i].first) == 0) throw CborException("duplicate map key")
                }
                head(out, 5, encoded.size.toLong())
                encoded.forEach { (k, v) -> out.write(k); write(out, v) }
            }
            is Cbor.Bool -> out.write(if (value.value) 0xF5 else 0xF4)
            Cbor.Null -> out.write(0xF6)
        }
    }

    private fun head(out: ByteArrayOutputStream, major: kotlin.Int, argument: Long) {
        val m = major shl 5
        when {
            argument < 0 -> throw CborException("argument out of range")
            argument < 24 -> out.write(m or argument.toInt())
            argument <= 0xFF -> { out.write(m or 24); out.write(argument.toInt()) }
            argument <= 0xFFFF -> { out.write(m or 25); be(out, argument, 2) }
            argument <= 0xFFFFFFFFL -> { out.write(m or 26); be(out, argument, 4) }
            else -> { out.write(m or 27); be(out, argument, 8) }
        }
    }

    private fun be(out: ByteArrayOutputStream, v: Long, bytes: kotlin.Int) {
        for (i in bytes - 1 downTo 0) out.write(((v ushr (8 * i)) and 0xFF).toInt())
    }

    internal fun compareBytes(a: ByteArray, b: ByteArray): kotlin.Int {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (d != 0) return d
        }
        return a.size - b.size
    }
}

/** Strict decoder: anything outside the subset, or not in deterministic form, is rejected. */
class CborDecoder private constructor(private val data: ByteArray, private val limits: CborLimits) {
    private var pos = 0
    private var items = 0

    companion object {
        fun decode(data: ByteArray, limits: CborLimits = CborLimits()): Cbor {
            val decoder = CborDecoder(data, limits)
            val value = decoder.read(0)
            if (decoder.pos != data.size) throw CborException("trailing bytes after CBOR item")
            return value
        }
    }

    private fun read(depth: kotlin.Int): Cbor {
        if (depth > limits.maxDepth) throw CborException("nesting too deep")
        if (++items > limits.maxItems) throw CborException("too many items")
        val initial = u8()
        val major = initial ushr 5
        val info = initial and 0x1F
        if (major == 7) {
            return when (info) {
                20 -> Cbor.Bool(false)
                21 -> Cbor.Bool(true)
                22 -> Cbor.Null
                else -> throw CborException("unsupported simple or float value")
            }
        }
        val argument = argument(info)
        return when (major) {
            0 -> { if (argument < 0) throw CborException("integer out of range"); Cbor.Int(argument) }
            1 -> { if (argument < 0) throw CborException("integer out of range"); Cbor.Int(-1 - argument) }
            2 -> Cbor.Bytes(take(length(argument, limits.maxStringBytes)))
            3 -> Cbor.Text(utf8(take(length(argument, limits.maxStringBytes))))
            4 -> {
                val n = length(argument, data.size - pos)   // every item needs at least one byte
                val list = ArrayList<Cbor>(n)
                repeat(n) { list.add(read(depth + 1)) }
                Cbor.Arr(list)
            }
            5 -> {
                val n = length(argument, (data.size - pos) / 2)
                val list = ArrayList<Pair<Cbor, Cbor>>(n)
                var previousKey: ByteArray? = null
                repeat(n) {
                    val keyStart = pos
                    val key = read(depth + 1)
                    if (key !is Cbor.Text && !(key is Cbor.Int && key.value >= 0)) throw CborException("unsupported map key")
                    val keyBytes = data.copyOfRange(keyStart, pos)
                    val prev = previousKey
                    if (prev != null && CborEncoder.compareBytes(prev, keyBytes) >= 0) {
                        throw CborException("map keys not in strictly ascending order")
                    }
                    previousKey = keyBytes
                    list.add(key to read(depth + 1))
                }
                Cbor.Map(list)
            }
            else -> throw CborException("tags are not supported")
        }
    }

    /** Reads the argument and enforces shortest-form encoding. A negative result means the value exceeds 2^63-1. */
    private fun argument(info: kotlin.Int): Long = when {
        info < 24 -> info.toLong()
        info == 24 -> uN(1).also { if (it < 24) throw CborException("non-shortest integer encoding") }
        info == 25 -> uN(2).also { if (it <= 0xFF) throw CborException("non-shortest integer encoding") }
        info == 26 -> uN(4).also { if (it <= 0xFFFF) throw CborException("non-shortest integer encoding") }
        info == 27 -> uN(8).also { if (it in 0..0xFFFFFFFFL) throw CborException("non-shortest integer encoding") }
        else -> throw CborException("indefinite length or reserved encoding")
    }

    private fun length(argument: Long, max: kotlin.Int): kotlin.Int {
        if (argument < 0 || argument > max) throw CborException("declared length exceeds limit or remaining data")
        return argument.toInt()
    }

    private fun u8(): kotlin.Int {
        if (pos >= data.size) throw CborException("unexpected end of data")
        return data[pos++].toInt() and 0xFF
    }

    private fun uN(bytes: kotlin.Int): Long {
        var v = 0L
        repeat(bytes) { v = (v shl 8) or u8().toLong() }
        return v
    }

    private fun take(n: kotlin.Int): ByteArray {
        if (n > data.size - pos) throw CborException("unexpected end of data")
        return data.copyOfRange(pos, pos + n).also { pos += n }
    }

    private fun utf8(bytes: ByteArray): String = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes)).toString()
    } catch (e: CharacterCodingException) {
        throw CborException("invalid UTF-8 in text string")
    }
}
