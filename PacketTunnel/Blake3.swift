import Foundation

/// Minimal BLAKE3 (hash + derive_key) for Shadowsocks 2022.
/// Portable reference implementation (32-bit words).
enum Blake3 {
    static let outLen = 32
    private static let blockLen = 64
    private static let chunkLen = 1024

    private static let iv: [UInt32] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]

    private static let flagChunkStart: UInt32 = 1
    private static let flagChunkEnd: UInt32 = 2
    private static let flagParent: UInt32 = 4
    private static let flagRoot: UInt32 = 8
    private static let flagKeyedHash: UInt32 = 16
    private static let flagDeriveKeyContext: UInt32 = 32
    private static let flagDeriveKeyMaterial: UInt32 = 64

    static func hash(_ data: Data, length: Int = outLen) -> Data {
        var hasher = Hasher(key: iv, flags: 0)
        hasher.update(data)
        return hasher.finalize(length: length)
    }

    /// BLAKE3 derive_key(context, key_material) → `length` bytes (SS2022 uses 16 or 32).
    static func deriveKey(context: String, keyMaterial: Data, length: Int) -> Data {
        var ctxHasher = Hasher(key: iv, flags: flagDeriveKeyContext)
        ctxHasher.update(Data(context.utf8))
        let contextKey = words(from: ctxHasher.finalize(length: outLen))
        var matHasher = Hasher(key: contextKey, flags: flagDeriveKeyMaterial)
        matHasher.update(keyMaterial)
        return matHasher.finalize(length: length)
    }

    // MARK: - Hasher

    private struct Hasher {
        private var key: [UInt32]
        private var flags: UInt32
        private var chunk: ChunkState
        private var cvStack: [[UInt32]] = []

        init(key: [UInt32], flags: UInt32) {
            self.key = key
            self.flags = flags
            self.chunk = ChunkState(key: key, chunkCounter: 0, flags: flags)
        }

        mutating func update(_ input: Data) {
            var data = input
            while !data.isEmpty {
                if chunk.length == Blake3.chunkLen {
                    let cv = chunk.output().chainingValue()
                    cvStackAppend(cv)
                    chunk = ChunkState(key: key, chunkCounter: chunk.chunkCounter &+ 1, flags: flags)
                }
                let take = min(Blake3.chunkLen - chunk.length, data.count)
                chunk.update(data.prefix(take))
                data.removeFirst(take)
            }
        }

        mutating func finalize(length: Int) -> Data {
            var output = chunk.output()
            var i = cvStack.count
            while i > 0 {
                i -= 1
                output = parentOutput(cvStack[i], output.chainingValue(), key: key, flags: flags)
            }
            return output.rootBytes(length: length)
        }

        private mutating func cvStackAppend(_ cv: [UInt32]) {
            var total = chunk.chunkCounter
            var cv = cv
            while total & 1 == 1 {
                total >>= 1
                let left = cvStack.removeLast()
                cv = parentOutput(left, cv, key: key, flags: flags).chainingValue()
            }
            cvStack.append(cv)
        }
    }

    private struct ChunkState {
        var chainingValue: [UInt32]
        var chunkCounter: UInt64
        var flags: UInt32
        var block = [UInt8](repeating: 0, count: Blake3.blockLen)
        var filled: Int = 0
        var blocksCompressed: Int = 0
        var length: Int = 0

        init(key: [UInt32], chunkCounter: UInt64, flags: UInt32) {
            self.chainingValue = key
            self.chunkCounter = chunkCounter
            self.flags = flags
        }

        mutating func update(_ input: Data) {
            for b in input {
                if filled == Blake3.blockLen {
                    chainingValue = compress(
                        chainingValue,
                        blockWords(block),
                        chunkCounter,
                        UInt32(Blake3.blockLen),
                        flags | startFlag()
                    )
                    blocksCompressed += 1
                    block = [UInt8](repeating: 0, count: Blake3.blockLen)
                    filled = 0
                }
                block[filled] = b
                filled += 1
                length += 1
            }
        }

        func output() -> Output {
            Output(
                inputCV: chainingValue,
                block: blockWords(block),
                blockLen: UInt32(filled),
                counter: chunkCounter,
                flags: flags | startFlag() | flagChunkEnd
            )
        }

        private func startFlag() -> UInt32 {
            blocksCompressed == 0 ? flagChunkStart : 0
        }
    }

    private struct Output {
        let inputCV: [UInt32]
        let block: [UInt32]
        let blockLen: UInt32
        let counter: UInt64
        let flags: UInt32

        func chainingValue() -> [UInt32] {
            compress(inputCV, block, counter, blockLen, flags)
        }

        func rootBytes(length: Int) -> Data {
            var out = Data()
            var counter: UInt64 = 0
            while out.count < length {
                let words = compress(inputCV, block, counter, blockLen, flags | flagRoot)
                for w in words {
                    var le = w.littleEndian
                    withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
                }
                counter &+= 1
            }
            return out.prefix(length)
        }
    }

    private static func parentOutput(_ left: [UInt32], _ right: [UInt32], key: [UInt32], flags: UInt32) -> Output {
        var block = left
        block.append(contentsOf: right)
        return Output(inputCV: key, block: block, blockLen: UInt32(blockLen), counter: 0, flags: flags | flagParent)
    }

    private static func blockWords(_ block: [UInt8]) -> [UInt32] {
        var tmp = block
        if tmp.count < 64 {
            tmp.append(contentsOf: [UInt8](repeating: 0, count: 64 - tmp.count))
        }
        var words = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 {
            let j = i * 4
            words[i] = UInt32(tmp[j])
                | UInt32(tmp[j + 1]) << 8
                | UInt32(tmp[j + 2]) << 16
                | UInt32(tmp[j + 3]) << 24
        }
        return words
    }

    private static func words(from data: Data) -> [UInt32] {
        var out = [UInt32](repeating: 0, count: 8)
        let bytes = [UInt8](data)
        for i in 0..<8 {
            let j = i * 4
            out[i] = UInt32(bytes[j])
                | UInt32(bytes[j + 1]) << 8
                | UInt32(bytes[j + 2]) << 16
                | UInt32(bytes[j + 3]) << 24
        }
        return out
    }

    private static let msgPerm: [Int] = [
        2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
    ]

    private static func compress(
        _ cv: [UInt32],
        _ block: [UInt32],
        _ counter: UInt64,
        _ blockLen: UInt32,
        _ flags: UInt32
    ) -> [UInt32] {
        var state: [UInt32] = [
            cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
            iv[0], iv[1], iv[2], iv[3],
            UInt32(truncatingIfNeeded: counter),
            UInt32(truncatingIfNeeded: counter >> 32),
            blockLen,
            flags,
        ]
        var m = block
        for _ in 0..<7 {
            round(&state, m: m)
            var permuted = [UInt32](repeating: 0, count: 16)
            for i in 0..<16 { permuted[i] = m[msgPerm[i]] }
            m = permuted
        }
        for i in 0..<8 {
            state[i] ^= state[i + 8]
            state[i + 8] ^= cv[i]
        }
        return Array(state.prefix(8))
    }

    private static func round(_ s: inout [UInt32], m: [UInt32]) {
        g(&s, 0, 4, 8, 12, m[0], m[1])
        g(&s, 1, 5, 9, 13, m[2], m[3])
        g(&s, 2, 6, 10, 14, m[4], m[5])
        g(&s, 3, 7, 11, 15, m[6], m[7])
        g(&s, 0, 5, 10, 15, m[8], m[9])
        g(&s, 1, 6, 11, 12, m[10], m[11])
        g(&s, 2, 7, 8, 13, m[12], m[13])
        g(&s, 3, 4, 9, 14, m[14], m[15])
    }

    private static func g(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ mx: UInt32, _ my: UInt32) {
        s[a] = s[a] &+ s[b] &+ mx
        s[d] = rotateRight(s[d] ^ s[a], 16)
        s[c] = s[c] &+ s[d]
        s[b] = rotateRight(s[b] ^ s[c], 12)
        s[a] = s[a] &+ s[b] &+ my
        s[d] = rotateRight(s[d] ^ s[a], 8)
        s[c] = s[c] &+ s[d]
        s[b] = rotateRight(s[b] ^ s[c], 7)
    }

    private static func rotateRight(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }
}
