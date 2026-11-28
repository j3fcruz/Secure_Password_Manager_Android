package com.patronhubdevs.phv.crypto

import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.util.Base64
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

class KeyFileException(message: String) : IllegalArgumentException(message)

/**
 * KeePass-compatible key files. The same file opens a PHV vault (format version 2) and a KeePass KDBX database.
 *
 * Reading follows KeePass 2.x:
 *  - XML key file, version 2.0 (.keyx): hex key data with a 4-byte SHA-256 check value;
 *  - XML key file, version 1.0 (.key): base64 key data;
 *  - exactly 32 bytes: used as the key;
 *  - exactly 64 hexadecimal characters: decoded;
 *  - anything else: SHA-256 of the whole file.
 * New key files are written in the 2.0 format with 32 random bytes, as KeePass does.
 */
object KeePassKeyFile {
    const val KEY_LENGTH = 32
    /** Larger files are refused rather than hashed: KeePass key files are tiny, and this bounds memory use. */
    const val MAX_FILE_SIZE = 16 * 1024 * 1024

    /** The 32-byte key the file stands for. The caller wipes it. */
    fun key(file: ByteArray): ByteArray {
        if (file.isEmpty()) throw KeyFileException("the key file is empty")
        if (file.size > MAX_FILE_SIZE) throw KeyFileException("the key file is too large")
        xmlKey(file)?.let { return it }
        if (file.size == KEY_LENGTH) return file.copyOf()
        if (file.size == 64 && file.all { isHex(it.toInt().toChar()) }) return hexToBytes(String(file, Charsets.US_ASCII))
        return MessageDigest.getInstance("SHA-256").digest(file)
    }

    /** A new key file in KeePass's XML 2.0 format. */
    fun generate(random: RandomSource = SystemRandom): ByteArray {
        val key = random.bytes(KEY_LENGTH)
        try {
            val hex = key.joinToString("") { "%02X".format(it) }
            val check = MessageDigest.getInstance("SHA-256").digest(key).copyOf(4).joinToString("") { "%02X".format(it) }
            val groups = hex.chunked(8)
            val text = buildString {
                append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeyFile>\n\t<Meta>\n\t\t<Version>2.0</Version>\n\t</Meta>\n")
                append("\t<Key>\n\t\t<Data Hash=\"").append(check).append("\">\n")
                append("\t\t\t").append(groups.subList(0, 4).joinToString(" ")).append('\n')
                append("\t\t\t").append(groups.subList(4, 8).joinToString(" ")).append('\n')
                append("\t\t</Data>\n\t</Key>\n</KeyFile>\n")
            }
            return text.toByteArray(Charsets.UTF_8)
        } finally {
            key.wipe()
        }
    }

    /** KeePass composite key for KDBX: SHA-256( SHA-256(UTF-8 password) || key-file key ), each part only if present. */
    fun kdbxCompositeKey(password: CharArray?, keyFileKey: ByteArray?): ByteArray {
        if ((password == null || password.isEmpty()) && keyFileKey == null) {
            throw KeyFileException("a password or a key file is required")
        }
        val sha = MessageDigest.getInstance("SHA-256")
        if (password != null && password.isNotEmpty()) {
            val utf8 = utf8(password)
            try {
                sha.update(MessageDigest.getInstance("SHA-256").digest(utf8))
            } finally {
                utf8.wipe()
            }
        }
        if (keyFileKey != null) sha.update(keyFileKey)
        return sha.digest()
    }

    /** KeePass hashes the password's UTF-8 bytes as typed, without Unicode normalisation. */
    private fun utf8(password: CharArray): ByteArray {
        val encoder = Charsets.UTF_8.newEncoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        val buffer = try {
            encoder.encode(java.nio.CharBuffer.wrap(password))
        } catch (e: java.nio.charset.CharacterCodingException) {
            throw CryptoParameterException("password is not valid Unicode")
        }
        val out = ByteArray(buffer.remaining()).also { buffer.get(it) }
        if (buffer.hasArray()) java.util.Arrays.fill(buffer.array(), 0)
        return out
    }

    private fun xmlKey(file: ByteArray): ByteArray? {
        val head = String(file, 0, minOf(file.size, 512), Charsets.ISO_8859_1).trimStart('\uFEFF', '\u00EF', '\u00BB', '\u00BF', ' ', '\t', '\r', '\n')
        if (!head.startsWith("<")) return null
        if (!String(file, Charsets.ISO_8859_1).contains("KeyFile")) return null
        val root = try {
            parseXml(file)
        } catch (e: Exception) {
            return null            // not XML after all: KeePass then treats the file as binary data
        }
        if (root.tagName != "KeyFile") return null
        val version = child(child(root, "Meta"), "Version")?.textContent?.trim() ?: throw KeyFileException("key file has no version")
        val data = child(child(root, "Key"), "Data") ?: throw KeyFileException("key file has no key data")
        return when {
            version.startsWith("1.0") -> try {
                Base64.getDecoder().decode(data.textContent.trim())
            } catch (e: IllegalArgumentException) {
                throw KeyFileException("key file data is not valid base64")
            }
            version.startsWith("2.0") -> {
                val hex = data.textContent.filterNot { it.isWhitespace() }
                if (hex.isEmpty() || hex.length % 2 != 0 || !hex.all(::isHex)) throw KeyFileException("key file data is not hexadecimal")
                val key = hexToBytes(hex)
                val expected = data.getAttribute("Hash").trim()
                if (expected.isNotEmpty()) {
                    val actual = MessageDigest.getInstance("SHA-256").digest(key).copyOf(4).joinToString("") { "%02X".format(it) }
                    if (!actual.equals(expected, ignoreCase = true)) throw KeyFileException("key file is damaged (check value mismatch)")
                }
                key
            }
            else -> throw KeyFileException("unsupported key file version $version")
        }
    }

    private fun child(parent: Element?, name: String): Element? {
        if (parent == null) return null
        val nodes = parent.childNodes
        for (i in 0 until nodes.length) {
            val n = nodes.item(i)
            if (n is Element && n.tagName == name) return n
        }
        return null
    }

    private fun isHex(c: Char) = c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'

    private fun hexToBytes(hex: String) = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    /** Small, hardened XML parse: no DTDs, no entity expansion (rejected before parsing). */
    internal fun parseXml(bytes: ByteArray): Element {
        val text = String(bytes, Charsets.ISO_8859_1)
        if (text.contains("<!DOCTYPE", ignoreCase = true) || text.contains("<!ENTITY", ignoreCase = true)) {
            throw KeyFileException("XML with a document type declaration is not accepted")
        }
        val factory = DocumentBuilderFactory.newInstance()
        factory.isNamespaceAware = false
        factory.isExpandEntityReferences = false
        try {
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        } catch (e: Exception) {
            // Android's parser does not know this feature; DOCTYPEs are rejected above in any case.
        }
        return factory.newDocumentBuilder().parse(ByteArrayInputStream(bytes)).documentElement
    }
}
