package dev.superv.app.core.protocol

import dev.superv.app.core.crypto.Blake3
import java.io.ByteArrayOutputStream
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-Kotlin Shadowsocks 2022 (SIP023) client engine:
 * supports `2022-blake3-aes-128-gcm` and `2022-blake3-aes-256-gcm` including
 * multi-user `base64(iPSK):base64(uPSK)` EIH chains.
 */
object Shadowsocks2022 {
    private const val SESSION_SUBKEY_CONTEXT = "shadowsocks 2022 session subkey"
    private const val IDENTITY_SUBKEY_CONTEXT = "shadowsocks 2022 identity subkey"

    enum class Method(val wireName: String, val keyLen: Int) {
        AES_128_GCM("2022-blake3-aes-128-gcm", 16),
        AES_256_GCM("2022-blake3-aes-256-gcm", 32);

        companion object {
            fun fromName(name: String): Method? = entries.firstOrNull { it.wireName.equals(name, true) }
        }
    }

    class AEAD(private val subkey: ByteArray) {
        private val nonce = ByteArray(12)

        fun seal(plaintext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(subkey, "AES"), GCMParameterSpec(128, nonce))
            val out = cipher.doFinal(plaintext)
            ShadowsocksAEAD.incrementNonceLE(nonce)
            return out
        }

        fun open(ciphertextAndTag: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(subkey, "AES"), GCMParameterSpec(128, nonce))
            val out = cipher.doFinal(ciphertextAndTag)
            ShadowsocksAEAD.incrementNonceLE(nonce)
            return out
        }
    }

    data class ClientSession(
        val wirePrefix: ByteArray,
        val encryptor: AEAD,
        val userPSK: ByteArray,
        val requestSalt: ByteArray
    )

    fun parseKeyChain(password: String, method: Method): List<ByteArray> {
        val parts = password.split(":")
        require(parts.isNotEmpty()) { "SS2022 password empty" }
        return parts.map { part ->
            val decoded = Base64.getDecoder().decode(part.trim())
            require(decoded.size == method.keyLen) {
                "SS2022 key length mismatch: expected ${method.keyLen}, got ${decoded.size}"
            }
            decoded
        }
    }

    fun deriveSessionSubkey(psk: ByteArray, salt: ByteArray, method: Method): ByteArray {
        val material = ByteArray(psk.size + salt.size)
        System.arraycopy(psk, 0, material, 0, psk.size)
        System.arraycopy(salt, 0, material, psk.size, salt.size)
        return Blake3.deriveKey(SESSION_SUBKEY_CONTEXT, material, method.keyLen)
    }

    private fun encryptIdentityHeader(iPSK: ByteArray, nextPSK: ByteArray, salt: ByteArray, method: Method): ByteArray {
        val material = ByteArray(iPSK.size + salt.size)
        System.arraycopy(iPSK, 0, material, 0, iPSK.size)
        System.arraycopy(salt, 0, material, iPSK.size, salt.size)
        val identitySubkey = Blake3.deriveKey(IDENTITY_SUBKEY_CONTEXT, material, method.keyLen)
        val nextHash = Blake3.hash(nextPSK, 32).copyOf(16)
        val aes = Cipher.getInstance("AES/ECB/NoPadding")
        aes.init(Cipher.ENCRYPT_MODE, SecretKeySpec(identitySubkey, "AES"))
        return aes.doFinal(nextHash)
    }

    fun beginClient(
        method: Method,
        password: String,
        host: String,
        port: Int,
        initialPayload: ByteArray = ByteArray(0)
    ): ClientSession {
        val keys = parseKeyChain(password, method)
        val userPSK = keys.last()
        val requestSalt = ShadowsocksAEAD.randomBytes(method.keyLen)
        val subkey = deriveSessionSubkey(userPSK, requestSalt, method)
        val encryptor = AEAD(subkey)

        // Variable header: ATYP+ADDR+PORT + padding_len(2B) + padding + initialPayload
        val addr = ShadowsocksAEAD.encodeAddress(host, port)
        val paddingLen = if (initialPayload.isEmpty()) 16 else 0
        val varHeader = ByteArrayOutputStream()
        varHeader.write(addr)
        varHeader.write((paddingLen ushr 8) and 0xFF)
        varHeader.write(paddingLen and 0xFF)
        if (paddingLen > 0) varHeader.write(ShadowsocksAEAD.randomBytes(paddingLen))
        if (initialPayload.isNotEmpty()) varHeader.write(initialPayload)
        val varBytes = varHeader.toByteArray()

        // Fixed header (11 bytes): type(0x00) + timestamp(8B BE) + varHeaderLen(2B BE)
        val nowSec = System.currentTimeMillis() / 1000L
        val fixed = ByteArray(11)
        fixed[0] = 0x00
        for (i in 0..7) {
            fixed[1 + i] = ((nowSec ushr (56 - i * 8)) and 0xFF).toByte()
        }
        fixed[9] = ((varBytes.size ushr 8) and 0xFF).toByte()
        fixed[10] = (varBytes.size and 0xFF).toByte()

        val wire = ByteArrayOutputStream()
        wire.write(requestSalt)
        // Extensible Identity Headers (iPSK0 -> iPSK1 -> ... -> uPSK)
        for (i in 0 until keys.size - 1) {
            wire.write(encryptIdentityHeader(keys[i], keys[i + 1], requestSalt, method))
        }
        wire.write(encryptor.seal(fixed))
        wire.write(encryptor.seal(varBytes))

        return ClientSession(wire.toByteArray(), encryptor, userPSK, requestSalt)
    }

    fun sealChunks(encryptor: AEAD, plaintext: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var offset = 0
        while (offset < plaintext.size) {
            val len = minOf(0xFFFF, plaintext.size - offset)
            val lenBytes = byteArrayOf(((len ushr 8) and 0xFF).toByte(), (len and 0xFF).toByte())
            out.write(encryptor.seal(lenBytes))
            out.write(encryptor.seal(plaintext.copyOfRange(offset, offset + len)))
            offset += len
        }
        return out.toByteArray()
    }

    class ServerReader(
        private val method: Method,
        private val userPSK: ByteArray,
        private val requestSalt: ByteArray
    ) {
        private var buffer = ByteArray(0)
        private var decryptor: AEAD? = null
        private var handshakeDone = false
        private var pendingLen: Int? = null

        val isHandshakeComplete: Boolean get() = handshakeDone

        fun feed(chunk: ByteArray): ByteArray {
            buffer += chunk
            val out = ByteArrayOutputStream()
            var offset = 0

            if (!handshakeDone) {
                val fixedHeaderLen = 1 + 8 + method.keyLen + 2
                val needed = method.keyLen + fixedHeaderLen + 16
                if (buffer.size < needed) return ByteArray(0)

                val responseSalt = buffer.copyOfRange(0, method.keyLen)
                offset = method.keyLen
                val subkey = deriveSessionSubkey(userPSK, responseSalt, method)
                val dec = AEAD(subkey)
                val fixed = dec.open(buffer.copyOfRange(offset, offset + fixedHeaderLen + 16))
                offset += fixedHeaderLen + 16

                require(fixed[0] == 0x01.toByte()) { "SS2022 bad response header type ${fixed[0]}" }
                val echoedSalt = fixed.copyOfRange(9, 9 + method.keyLen)
                require(echoedSalt.contentEquals(requestSalt)) { "SS2022 response request-salt mismatch" }
                val firstChunkLen = ((fixed[9 + method.keyLen].toInt() and 0xFF) shl 8) or
                    (fixed[10 + method.keyLen].toInt() and 0xFF)

                decryptor = dec
                handshakeDone = true
                if (firstChunkLen > 0) {
                    pendingLen = firstChunkLen
                }
            }

            val dec = decryptor ?: return ByteArray(0)
            while (true) {
                val len = pendingLen
                if (len == null) {
                    if (buffer.size - offset < 2 + 16) break
                    val decLen = dec.open(buffer.copyOfRange(offset, offset + 18))
                    offset += 18
                    pendingLen = ((decLen[0].toInt() and 0xFF) shl 8) or (decLen[1].toInt() and 0xFF)
                } else {
                    if (buffer.size - offset < len + 16) break
                    val plain = dec.open(buffer.copyOfRange(offset, offset + len + 16))
                    offset += len + 16
                    pendingLen = null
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
