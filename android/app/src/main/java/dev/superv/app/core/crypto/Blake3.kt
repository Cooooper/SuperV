package dev.superv.app.core.crypto

/**
 * Pure-Kotlin BLAKE3 implementation (hash + deriveKey), matching SuperV's Swift Blake3.swift
 * and the official BLAKE3 specification for Shadowsocks 2022 (SIP023).
 */
object Blake3 {
    private val IV = intArrayOf(
        0x6A09E667, 0xBB67AE85.toInt(), 0x3C6EF372, 0xA54FF53A.toInt(),
        0x510E527F, 0x9B05688C.toInt(), 0x1F83D9AB, 0x5BE0CD19
    )

    private val MSG_PERM = intArrayOf(2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)

    private const val BLOCK_LEN = 64
    private const val CHUNK_LEN = 1024

    private const val FLAG_CHUNK_START = 1 shl 0
    private const val FLAG_CHUNK_END = 1 shl 1
    private const val FLAG_PARENT = 1 shl 2
    private const val FLAG_ROOT = 1 shl 3
    private const val FLAG_DERIVE_KEY_CONTEXT = 1 shl 5
    private const val FLAG_DERIVE_KEY_MATERIAL = 1 shl 6

    fun hash(input: ByteArray, outputLength: Int = 32): ByteArray {
        val h = Hasher(IV, 0)
        h.update(input)
        return h.finalize(outputLength)
    }

    fun deriveKey(context: String, keyMaterial: ByteArray, outputLength: Int = 32): ByteArray {
        val ctxHasher = Hasher(IV, FLAG_DERIVE_KEY_CONTEXT)
        ctxHasher.update(context.toByteArray(Charsets.UTF_8))
        val ctxKeyBytes = ctxHasher.finalize(32)
        val ctxWords = IntArray(8) { i -> readLE32(ctxKeyBytes, i * 4) }

        val matHasher = Hasher(ctxWords, FLAG_DERIVE_KEY_MATERIAL)
        matHasher.update(keyMaterial)
        return matHasher.finalize(outputLength)
    }

    private fun rotr32(v: Int, n: Int): Int = (v ushr n) or (v shl (32 - n))

    private fun g(state: IntArray, a: Int, b: Int, c: Int, d: Int, mx: Int, my: Int) {
        state[a] = state[a] + state[b] + mx
        state[d] = rotr32(state[d] xor state[a], 16)
        state[c] = state[c] + state[d]
        state[b] = rotr32(state[b] xor state[c], 12)
        state[a] = state[a] + state[b] + my
        state[d] = rotr32(state[d] xor state[a], 8)
        state[c] = state[c] + state[d]
        state[b] = rotr32(state[b] xor state[c], 7)
    }

    private fun round(state: IntArray, m: IntArray) {
        g(state, 0, 4, 8, 12, m[0], m[1])
        g(state, 1, 5, 9, 13, m[2], m[3])
        g(state, 2, 6, 10, 14, m[4], m[5])
        g(state, 3, 7, 11, 15, m[6], m[7])
        g(state, 0, 5, 10, 15, m[8], m[9])
        g(state, 1, 6, 11, 12, m[10], m[11])
        g(state, 2, 7, 8, 13, m[12], m[13])
        g(state, 3, 4, 9, 14, m[14], m[15])
    }

    private fun permute(m: IntArray) {
        val next = IntArray(16) { i -> m[MSG_PERM[i]] }
        System.arraycopy(next, 0, m, 0, 16)
    }

    private fun compress(
        cv: IntArray,
        blockWords: IntArray,
        counter: Long,
        blockLen: Int,
        flags: Int
    ): IntArray {
        val state = intArrayOf(
            cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
            IV[0], IV[1], IV[2], IV[3],
            counter.toInt(), (counter ushr 32).toInt(), blockLen, flags
        )
        val m = blockWords.copyOf()
        repeat(7) { r ->
            round(state, m)
            if (r < 6) permute(m)
        }
        for (i in 0..7) {
            state[i] = state[i] xor state[i + 8]
            state[i + 8] = state[i + 8] xor cv[i]
        }
        return state
    }

    private fun first8(words: IntArray): IntArray = words.copyOf(8)

    private fun readLE32(buf: ByteArray, offset: Int): Int {
        return (buf[offset].toInt() and 0xFF) or
            ((buf[offset + 1].toInt() and 0xFF) shl 8) or
            ((buf[offset + 2].toInt() and 0xFF) shl 16) or
            ((buf[offset + 3].toInt() and 0xFF) shl 24)
    }

    private fun blockToWords(block: ByteArray): IntArray = IntArray(16) { i -> readLE32(block, i * 4) }

    private class Output(
        val inputCV: IntArray,
        val blockWords: IntArray,
        val counter: Long,
        val blockLen: Int,
        val flags: Int
    ) {
        fun chainingValue(): IntArray = first8(compress(inputCV, blockWords, counter, blockLen, flags))

        fun rootOutputBytes(length: Int): ByteArray {
            val out = ByteArray(length)
            var offset = 0
            var outputBlockCounter = 0L
            while (offset < length) {
                val words = compress(inputCV, blockWords, outputBlockCounter, blockLen, flags or FLAG_ROOT)
                for (w in words) {
                    if (offset >= length) break
                    for (b in 0..3) {
                        if (offset >= length) break
                        out[offset++] = ((w ushr (b * 8)) and 0xFF).toByte()
                    }
                }
                outputBlockCounter++
            }
            return out
        }
    }

    private class ChunkState(
        val keyWords: IntArray,
        val chunkCounter: Long,
        val flags: Int
    ) {
        var cv: IntArray = keyWords.copyOf()
        val block = ByteArray(BLOCK_LEN)
        var blockLen = 0
        var blocksCompressed = 0

        fun len(): Int = BLOCK_LEN * blocksCompressed + blockLen

        private fun startFlag(): Int = if (blocksCompressed == 0) FLAG_CHUNK_START else 0

        fun update(input: ByteArray, offsetIn: Int, lengthIn: Int) {
            var pos = offsetIn
            var rem = lengthIn
            while (rem > 0) {
                if (blockLen == BLOCK_LEN) {
                    val words = blockToWords(block)
                    cv = first8(compress(cv, words, chunkCounter, BLOCK_LEN, flags or startFlag()))
                    blocksCompressed++
                    block.fill(0)
                    blockLen = 0
                }
                val take = minOf(BLOCK_LEN - blockLen, rem)
                System.arraycopy(input, pos, block, blockLen, take)
                blockLen += take
                pos += take
                rem -= take
            }
        }

        fun output(): Output {
            val padded = block.copyOf()
            return Output(cv.copyOf(), blockToWords(padded), chunkCounter, blockLen, flags or startFlag() or FLAG_CHUNK_END)
        }
    }

    private class Hasher(private val keyWords: IntArray, private val flags: Int) {
        private var chunkState = ChunkState(keyWords, 0L, flags)
        private val cvStack = Array(54) { IntArray(8) }
        private var cvStackLen = 0

        private fun parentOutput(left: IntArray, right: IntArray): Output {
            val words = IntArray(16)
            System.arraycopy(left, 0, words, 0, 8)
            System.arraycopy(right, 0, words, 8, 8)
            return Output(keyWords, words, 0L, BLOCK_LEN, FLAG_PARENT or flags)
        }

        private fun addChunkCV(newCV: IntArray, totalChunks: Long) {
            var cv = newCV
            var chunks = totalChunks
            while ((chunks and 1L) == 0L) {
                cv = parentOutput(cvStack[--cvStackLen], cv).chainingValue()
                chunks = chunks ushr 1
            }
            cvStack[cvStackLen++] = cv
        }

        fun update(input: ByteArray) {
            var pos = 0
            while (pos < input.size) {
                if (chunkState.len() == CHUNK_LEN) {
                    val cv = chunkState.output().chainingValue()
                    val totalChunks = chunkState.chunkCounter + 1L
                    addChunkCV(cv, totalChunks)
                    chunkState = ChunkState(keyWords, totalChunks, flags)
                }
                val want = CHUNK_LEN - chunkState.len()
                val take = minOf(want, input.size - pos)
                chunkState.update(input, pos, take)
                pos += take
            }
        }

        fun finalize(length: Int): ByteArray {
            var output = chunkState.output()
            var remaining = cvStackLen
            while (remaining > 0) {
                remaining--
                output = parentOutput(cvStack[remaining], output.chainingValue())
            }
            return output.rootOutputBytes(length)
        }
    }
}
