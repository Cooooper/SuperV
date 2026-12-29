package dev.superv.app.core.protocol

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-Kotlin Shadowsocks AEAD (SIP004) + SOCKS5 address codec.
 * Supports aes-128-gcm, aes-256-gcm, and chacha20-ietf-poly1305.
 */
object ShadowsocksAEAD {
    private val rng = SecureRandom()

    enum class Method(val wireName: String, val keyLen: Int, val saltLen: Int, val isChaCha: Boolean) {
        AES_128_GCM("aes-128-gcm", 16, 16, false),
        AES_256_GCM("aes-256-gcm", 32, 32, false),
        CHACHA20_POLY1305("chacha20-ietf-poly1305", 32, 32, true);

        companion object {
            fun fromName(name: String): Method? = when (name.lowercase()) {
                "aes-128-gcm" -> AES_128_GCM
                "aes-256-gcm" -> AES_256_GCM
                "chacha20-ietf-poly1305", "chacha20-poly1305" -> CHACHA20_POLY1305
                else -> null
            }
        }
    }

    fun masterKey(password: String, method: Method): ByteArray {
        val passBytes = password.toByteArray(Charsets.UTF_8)
        val md5 = MessageDigest.getInstance("MD5")
        val out = ByteArrayOutputStream()
        var prev = ByteArray(0)
        while (out.size() < method.keyLen) {
            md5.reset()
            md5.update(prev)
            md5.update(passBytes)
            prev = md5.digest()
            out.write(prev)
        }
        return out.toByteArray().copyOf(method.keyLen)
    }

    fun deriveSubkey(masterKey: ByteArray, salt: ByteArray, method: Method): ByteArray {
        val prk = hmacSha1(salt, masterKey)
        val info = "ss-subkey".toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < method.keyLen) {
            val input = ByteArrayOutputStream()
            input.write(t)
            input.write(info)
            input.write(counter++)
            t = hmacSha1(prk, input.toByteArray())
            out.write(t)
        }
        return out.toByteArray().copyOf(method.keyLen)
    }

    private fun hmacSha1(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    fun randomBytes(count: Int): ByteArray = ByteArray(count).also { rng.nextBytes(it) }

    fun encodeAddress(host: String, port: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val cleaned = host.trim().trim('[', ']')
        val ipv4 = dev.superv.app.core.rules.RuleEngine.parseIPv4(cleaned)
        if (ipv4 != null) {
            out.write(0x01)
            out.write(((ipv4 shr 24) and 0xFF).toInt())
            out.write(((ipv4 shr 16) and 0xFF).toInt())
            out.write(((ipv4 shr 8) and 0xFF).toInt())
            out.write((ipv4 and 0xFF).toInt())
        } else if (cleaned.contains(':')) {
            val bytes = runCatching { InetAddress.getByName(cleaned).address }.getOrNull()
            if (bytes != null && bytes.size == 16) {
                out.write(0x04)
                out.write(bytes)
            } else {
                val domain = cleaned.toByteArray(Charsets.UTF_8)
                out.write(0x03)
                out.write(domain.size and 0xFF)
                out.write(domain)
            }
        } else {
            val domain = cleaned.toByteArray(Charsets.UTF_8)
            out.write(0x03)
            out.write(domain.size and 0xFF)
            out.write(domain)
        }
        out.write((port ushr 8) and 0xFF)
        out.write(port and 0xFF)
        return out.toByteArray()
    }

    internal fun aeadSeal(method: Method, key: ByteArray, nonce: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = if (method.isChaCha) {
            Cipher.getInstance("ChaCha20-Poly1305").apply {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
            }
        } else {
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            }
        }
        return cipher.doFinal(plaintext)
    }

    internal fun aeadOpen(method: Method, key: ByteArray, nonce: ByteArray, ciphertextAndTag: ByteArray): ByteArray {
        val cipher = if (method.isChaCha) {
            Cipher.getInstance("ChaCha20-Poly1305").apply {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
            }
        } else {
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            }
        }
        return cipher.doFinal(ciphertextAndTag)
    }

    internal fun incrementNonceLE(nonce: ByteArray) {
        for (i in nonce.indices) {
            val v = (nonce[i].toInt() and 0xFF) + 1
            nonce[i] = (v and 0xFF).toByte()
            if (v <= 0xFF) break
        }
    }

    class Encryptor(private val method: Method, masterKey: ByteArray) {
        val salt: ByteArray = randomBytes(method.saltLen)
        private val subkey: ByteArray = deriveSubkey(masterKey, salt, method)
        private val nonce = ByteArray(12)

        fun seal(plaintext: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            var offset = 0
            while (offset < plaintext.size) {
                val len = minOf(0x3FFF, plaintext.size - offset)
                val lenBytes = byteArrayOf(((len ushr 8) and 0xFF).toByte(), (len and 0xFF).toByte())
                out.write(aeadSeal(method, subkey, nonce, lenBytes))
                incrementNonceLE(nonce)
                val slice = plaintext.copyOfRange(offset, offset + len)
                out.write(aeadSeal(method, subkey, nonce, slice))
                incrementNonceLE(nonce)
                offset += len
            }
            return out.toByteArray()
        }
    }

    class Decryptor(private val method: Method, masterKey: ByteArray, salt: ByteArray) {
        private val subkey: ByteArray = deriveSubkey(masterKey, salt, method)
        private val nonce = ByteArray(12)
        private var buffer = ByteArray(0)
        private var pendingPayloadLen: Int? = null

        fun feed(chunk: ByteArray): ByteArray {
            buffer += chunk
            val out = ByteArrayOutputStream()
            var offset = 0
            while (true) {
                val payloadLen = pendingPayloadLen
                if (payloadLen == null) {
                    if (buffer.size - offset < 2 + 16) break
                    val encLen = buffer.copyOfRange(offset, offset + 18)
                    val decLen = aeadOpen(method, subkey, nonce, encLen)
                    incrementNonceLE(nonce)
                    offset += 18
                    pendingPayloadLen = ((decLen[0].toInt() and 0xFF) shl 8) or (decLen[1].toInt() and 0xFF)
                } else {
                    if (buffer.size - offset < payloadLen + 16) break
                    val encPayload = buffer.copyOfRange(offset, offset + payloadLen + 16)
                    val plain = aeadOpen(method, subkey, nonce, encPayload)
                    incrementNonceLE(nonce)
                    offset += payloadLen + 16
                    pendingPayloadLen = null
                    out.write(plain)
                }
            }
            if (offset > 0) {
                buffer = buffer.copyOfRange(offset, buffer.size)
            }
            return out.toByteArray()
        }
    }
}
