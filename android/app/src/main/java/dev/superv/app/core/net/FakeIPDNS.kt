package dev.superv.app.core.net

import dev.superv.app.core.rules.RuleEngine
import java.io.ByteArrayOutputStream

/**
 * Bounded LRU Fake-IP pool (198.18.0.2 - 198.19.255.254) + RFC 1035 DNS A-record synthesizer.
 */
class FakeIPPool(capacity: Int = 4096) {
    private val cap = capacity.coerceIn(16, MAX_OFFSET.toInt())
    private val lock = Any()
    private var nextCursor = 0L
    private val domainToIP = LinkedHashMap<String, Long>(64, 0.75f, true)
    private val ipToDomain = HashMap<Long, String>()

    val count: Int
        get() = synchronized(lock) { domainToIP.size }

    fun allocate(rawDomain: String): String {
        val domain = rawDomain.trim('.', ' ', '\t', '\r', '\n').lowercase()
        synchronized(lock) {
            domainToIP[domain]?.let { return formatIPv4(it) }
            val assigned: Long = if (domainToIP.size >= cap) {
                val eldest = domainToIP.entries.iterator().next()
                domainToIP.remove(eldest.key)
                ipToDomain.remove(eldest.value)
                eldest.value
            } else {
                var candidate = BASE_ADDRESS + (nextCursor % MAX_OFFSET)
                nextCursor++
                while (ipToDomain.containsKey(candidate)) {
                    candidate = BASE_ADDRESS + (nextCursor % MAX_OFFSET)
                    nextCursor++
                }
                candidate
            }
            domainToIP[domain] = assigned
            ipToDomain[assigned] = domain
            return formatIPv4(assigned)
        }
    }

    fun lookupDomain(ip: String): String? {
        val value = RuleEngine.parseIPv4(ip) ?: return null
        return synchronized(lock) { ipToDomain[value] }
    }

    fun reset() {
        synchronized(lock) {
            domainToIP.clear()
            ipToDomain.clear()
            nextCursor = 0
        }
    }

    companion object {
        const val BASE_ADDRESS = 0xC612_0002L // 198.18.0.2
        const val MAX_OFFSET = 0x0001_FFFCL

        fun isFakeIP(ip: String): Boolean {
            val value = RuleEngine.parseIPv4(ip) ?: return false
            return (value and 0xFFFE_0000L) == 0xC612_0000L && value >= BASE_ADDRESS
        }

        fun formatIPv4(value: Long): String =
            "${(value shr 24) and 0xFF}.${(value shr 16) and 0xFF}.${(value shr 8) and 0xFF}.${value and 0xFF}"
    }
}

object DNSMessage {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28

    data class Query(
        val transactionId: Int,
        val domain: String,
        val qtype: Int,
        val qclass: Int,
        val questionEndOffset: Int
    )

    fun parseQuery(data: ByteArray): Query? {
        if (data.size < 17) return null
        if ((data[2].toInt() and 0x80) != 0) return null
        val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        if (qdCount < 1) return null
        val txId = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)

        var pos = 12
        val labels = mutableListOf<String>()
        while (pos < data.size) {
            val len = data[pos++].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) != 0 || pos + len > data.size) return null
            labels.add(String(data, pos, len, Charsets.US_ASCII))
            pos += len
        }
        if (labels.isEmpty() || pos + 4 > data.size) return null
        val qtype = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        val qclass = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
        pos += 4
        return Query(txId, labels.joinToString(".").lowercase(), qtype, qclass, pos)
    }

    fun buildARecordResponse(query: ByteArray, ipv4: String, ttl: Int = 60): ByteArray? {
        val parsed = parseQuery(query) ?: return null
        val ipValue = RuleEngine.parseIPv4(ipv4) ?: return null
        val rdFlag = query[2].toInt() and 0x01

        val out = ByteArrayOutputStream(parsed.questionEndOffset + 16)
        out.write((parsed.transactionId ushr 8) and 0xFF)
        out.write(parsed.transactionId and 0xFF)
        out.write(0x81 or rdFlag)
        out.write(0x80)
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))
        out.write(query, 12, parsed.questionEndOffset - 12)
        out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01))
        out.write((ttl ushr 24) and 0xFF)
        out.write((ttl ushr 16) and 0xFF)
        out.write((ttl ushr 8) and 0xFF)
        out.write(ttl and 0xFF)
        out.write(byteArrayOf(0x00, 0x04))
        out.write(((ipValue shr 24) and 0xFF).toInt())
        out.write(((ipValue shr 16) and 0xFF).toInt())
        out.write(((ipValue shr 8) and 0xFF).toInt())
        out.write((ipValue and 0xFF).toInt())
        return out.toByteArray()
    }
}
