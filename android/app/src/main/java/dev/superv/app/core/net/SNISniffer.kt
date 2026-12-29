package dev.superv.app.core.net

/**
 * Passive sniffer that extracts hostnames from TLS ClientHello SNI (RFC 6066)
 * or plaintext HTTP `Host:` headers.
 */
object SNISniffer {
    fun extractHost(data: ByteArray): String? =
        extractTLSSNI(data) ?: extractHTTPHost(data)

    fun extractTLSSNI(data: ByteArray): String? {
        if (data.size < 5 || (data[0].toInt() and 0xFF) != 0x16) return null
        val recordLen = ((data[3].toInt() and 0xFF) shl 8) or (data[4].toInt() and 0xFF)
        val recordEnd = minOf(data.size, 5 + recordLen)
        var pos = 5

        if (pos + 4 > recordEnd || (data[pos].toInt() and 0xFF) != 0x01) return null
        val hsLen = ((data[pos + 1].toInt() and 0xFF) shl 16) or
            ((data[pos + 2].toInt() and 0xFF) shl 8) or
            (data[pos + 3].toInt() and 0xFF)
        pos += 4
        val hsEnd = minOf(recordEnd, pos + hsLen)

        if (pos + 34 > hsEnd) return null
        pos += 34

        if (pos + 1 > hsEnd) return null
        pos += 1 + (data[pos].toInt() and 0xFF)

        if (pos + 2 > hsEnd) return null
        val csLen = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        pos += 2 + csLen

        if (pos + 1 > hsEnd) return null
        pos += 1 + (data[pos].toInt() and 0xFF)

        if (pos + 2 > hsEnd) return null
        val extLen = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        pos += 2
        val extEnd = minOf(hsEnd, pos + extLen)

        while (pos + 4 <= extEnd) {
            val extType = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val len = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + len > extEnd) return null
            if (extType == 0x0000) {
                var sniPos = pos
                if (sniPos + 2 > pos + len) return null
                val listLen = ((data[sniPos].toInt() and 0xFF) shl 8) or (data[sniPos + 1].toInt() and 0xFF)
                sniPos += 2
                val listEnd = minOf(pos + len, sniPos + listLen)
                while (sniPos + 3 <= listEnd) {
                    val nameType = data[sniPos].toInt() and 0xFF
                    val nameLen = ((data[sniPos + 1].toInt() and 0xFF) shl 8) or (data[sniPos + 2].toInt() and 0xFF)
                    sniPos += 3
                    if (sniPos + nameLen > listEnd) return null
                    if (nameType == 0x00 && nameLen > 0) {
                        val host = String(data, sniPos, nameLen, Charsets.UTF_8).trim().lowercase()
                        if (host.isNotEmpty()) return host
                    }
                    sniPos += nameLen
                }
                return null
            }
            pos += len
        }
        return null
    }

    fun extractHTTPHost(data: ByteArray): String? {
        if (data.isEmpty()) return null
        val text = String(data, 0, minOf(data.size, 4096), Charsets.ISO_8859_1)
        val methods = listOf("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ")
        if (methods.none { text.startsWith(it) }) return null
        for (line in text.split("\r\n")) {
            if (line.isEmpty()) break
            if (line.startsWith("host:", ignoreCase = true)) {
                val raw = line.substring(5).trim()
                if (raw.isEmpty()) return null
                if (raw.startsWith("[")) {
                    val close = raw.indexOf(']')
                    if (close > 1) return raw.substring(1, close).lowercase()
                }
                val colon = raw.lastIndexOf(':')
                return (if (colon > 0) raw.substring(0, colon) else raw).lowercase()
            }
        }
        return null
    }
}
