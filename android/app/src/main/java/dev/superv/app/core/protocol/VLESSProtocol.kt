package dev.superv.app.core.protocol

import dev.superv.app.core.rules.RuleEngine
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.UUID

/**
 * Pure-Kotlin VLESS v0 protocol encoder/decoder and stateful response header stripper.
 */
object VLESSProtocol {
    fun parseUUIDBytes(raw: String): ByteArray? {
        val uuid = runCatching { UUID.fromString(raw.trim()) }.getOrNull() ?: return null
        val buf = ByteBuffer.allocate(16)
        buf.putLong(uuid.mostSignificantBits)
        buf.putLong(uuid.leastSignificantBits)
        return buf.array()
    }

    fun encodeAddress(host: String): ByteArray {
        val out = ByteArrayOutputStream()
        val cleaned = host.trim().trim('[', ']')
        val ipv4 = RuleEngine.parseIPv4(cleaned)
        if (ipv4 != null) {
            out.write(0x01)
            out.write(((ipv4 shr 24) and 0xFF).toInt())
            out.write(((ipv4 shr 16) and 0xFF).toInt())
            out.write(((ipv4 shr 8) and 0xFF).toInt())
            out.write((ipv4 and 0xFF).toInt())
            return out.toByteArray()
        }
        if (cleaned.contains(':')) {
            val bytes = runCatching { InetAddress.getByName(cleaned).address }.getOrNull()
            if (bytes != null && bytes.size == 16) {
                out.write(0x03)
                out.write(bytes)
                return out.toByteArray()
            }
        }
        val domain = cleaned.toByteArray(Charsets.UTF_8)
        require(domain.isNotEmpty() && domain.size <= 255) { "Invalid VLESS host: $host" }
        out.write(0x02)
        out.write(domain.size)
        out.write(domain)
        return out.toByteArray()
    }

    fun encodeRequest(
        uuid: String,
        host: String,
        port: Int,
        command: Byte = 0x01,
        initialPayload: ByteArray = ByteArray(0)
    ): ByteArray {
        val uuidBytes = parseUUIDBytes(uuid) ?: throw IllegalArgumentException("Invalid VLESS UUID: $uuid")
        val addr = encodeAddress(host)
        val out = ByteArrayOutputStream(21 + addr.size + initialPayload.size)
        out.write(0x00) // version 0
        out.write(uuidBytes)
        out.write(0x00) // addons length = 0
        out.write(command.toInt())
        out.write((port ushr 8) and 0xFF)
        out.write(port and 0xFF)
        out.write(addr)
        if (initialPayload.isNotEmpty()) out.write(initialPayload)
        return out.toByteArray()
    }

    data class ParsedRequest(
        val version: Byte,
        val uuid: UUID,
        val command: Byte,
        val host: String,
        val port: Int,
        val payload: ByteArray
    )

    fun parseRequest(data: ByteArray): ParsedRequest? {
        if (data.size < 22 || data[0] != 0x00.toByte()) return null
        val bb = ByteBuffer.wrap(data, 1, 16)
        val uuid = UUID(bb.long, bb.long)
        val addonsLen = data[17].toInt() and 0xFF
        var pos = 18 + addonsLen
        if (data.size < pos + 4) return null
        val cmd = data[pos++]
        val port = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        pos += 2
        val atyp = data[pos++].toInt() and 0xFF
        val host = when (atyp) {
            0x01 -> {
                if (data.size < pos + 4) return null
                val h = (0..3).joinToString(".") { (data[pos + it].toInt() and 0xFF).toString() }
                pos += 4
                h
            }
            0x02 -> {
                if (data.size <= pos) return null
                val len = data[pos++].toInt() and 0xFF
                if (data.size < pos + len) return null
                val h = String(data, pos, len, Charsets.UTF_8)
                pos += len
                h
            }
            0x03 -> {
                if (data.size < pos + 16) return null
                val h = (0 until 16 step 2).joinToString(":") {
                    "%02x%02x".format(data[pos + it], data[pos + it + 1])
                }
                pos += 16
                h
            }
            else -> return null
        }
        val payload = if (pos < data.size) data.copyOfRange(pos, data.size) else ByteArray(0)
        return ParsedRequest(0, uuid, cmd, host, port, payload)
    }

    class ResponseReader {
        private var headerDone = false
        private var buffer = ByteArray(0)

        val isHeaderComplete: Boolean get() = headerDone

        fun feed(chunk: ByteArray): ByteArray {
            if (headerDone) return chunk
            buffer += chunk
            if (buffer.size < 2) return ByteArray(0)
            require(buffer[0] == 0x00.toByte()) { "Unsupported VLESS response version ${buffer[0]}" }
            val addonsLen = buffer[1].toInt() and 0xFF
            val headerLen = 2 + addonsLen
            if (buffer.size < headerLen) return ByteArray(0)
            headerDone = true
            val rest = if (buffer.size > headerLen) buffer.copyOfRange(headerLen, buffer.size) else ByteArray(0)
            buffer = ByteArray(0)
            return rest
        }
    }
}
