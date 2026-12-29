package dev.superv.app.core.protocol

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/**
 * Pure-Kotlin Trojan protocol codec (hex(SHA224(password)) + CRLF + CMD + SOCKS5Addr + CRLF + payload).
 */
object TrojanProtocol {
    private val CRLF = byteArrayOf(0x0D, 0x0A)

    fun passwordHash(password: String): String {
        val digest = MessageDigest.getInstance("SHA-224").digest(password.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun encodeRequest(
        password: String,
        host: String,
        port: Int,
        command: Byte = 0x01,
        initialPayload: ByteArray = ByteArray(0)
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(passwordHash(password).toByteArray(Charsets.US_ASCII))
        out.write(CRLF)
        out.write(command.toInt())
        out.write(ShadowsocksAEAD.encodeAddress(host, port))
        out.write(CRLF)
        if (initialPayload.isNotEmpty()) out.write(initialPayload)
        return out.toByteArray()
    }

    data class ParsedRequest(
        val passwordHash: String,
        val command: Byte,
        val host: String,
        val port: Int,
        val payload: ByteArray
    )

    fun parseRequest(data: ByteArray): ParsedRequest? {
        if (data.size < 56 + 2 + 1 + 4 + 2) return null
        if (data[56] != 0x0D.toByte() || data[57] != 0x0A.toByte()) return null
        val hash = String(data, 0, 56, Charsets.US_ASCII)
        val cmd = data[58]
        val atyp = data[59].toInt() and 0xFF
        var pos = 60
        val host = when (atyp) {
            0x01 -> {
                if (data.size < pos + 4 + 4) return null
                val h = (0..3).joinToString(".") { (data[pos + it].toInt() and 0xFF).toString() }
                pos += 4
                h
            }
            0x03 -> {
                if (data.size <= pos) return null
                val len = data[pos++].toInt() and 0xFF
                if (data.size < pos + len + 4) return null
                val h = String(data, pos, len, Charsets.UTF_8)
                pos += len
                h
            }
            0x04 -> {
                if (data.size < pos + 16 + 4) return null
                val h = (0 until 16 step 2).joinToString(":") {
                    "%02x%02x".format(data[pos + it], data[pos + it + 1])
                }
                pos += 16
                h
            }
            else -> return null
        }
        val port = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        pos += 2
        if (data.size < pos + 2 || data[pos] != 0x0D.toByte() || data[pos + 1] != 0x0A.toByte()) return null
        pos += 2
        val payload = if (pos < data.size) data.copyOfRange(pos, data.size) else ByteArray(0)
        return ParsedRequest(hash, cmd, host, port, payload)
    }
}
