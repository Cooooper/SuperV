import Foundation
import CryptoKit
import CommonCrypto

/// Shadowsocks 2022 (SIP022) TCP + Extensible Identity Headers (SIP023).
enum Shadowsocks2022 {
    enum Method: String {
        case aes128 = "2022-blake3-aes-128-gcm"
        case aes256 = "2022-blake3-aes-256-gcm"

        init?(name: String) {
            self.init(rawValue: name.lowercased())
        }

        var keyLen: Int { self == .aes128 ? 16 : 32 }
        var saltLen: Int { keyLen }
        /// SIP022 fixed request header: type(1) + timestamp(8) + length(2)
        var requestFixedPlainLen: Int { 1 + 8 + 2 }
        /// SIP022 fixed response header: type(1) + timestamp(8) + request_salt + length(2)
        var responseFixedPlainLen: Int { 1 + 8 + saltLen + 2 }
    }

    enum SSError: Error {
        case badPassword
        case crypto
        case handshake
        case badLength
    }

    struct Keys {
        var identityPSKs: [Data]
        var userPSK: Data
    }

    /// Parse `base64` or `base64(iPSK):base64(uPSK)` (:-separated chain).
    static func parseKeys(_ password: String, method: Method) throws -> Keys {
        let parts = password
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: ":", omittingEmptySubsequences: false)
            .map(String.init)
        guard !parts.isEmpty else { throw SSError.badPassword }

        func decodePart(_ s: String) throws -> Data {
            let padded = s + String(repeating: "=", count: (4 - s.count % 4) % 4)
            guard let d = Data(base64Encoded: s) ?? Data(base64Encoded: padded) else {
                throw SSError.badPassword
            }
            if d.count == method.keyLen { return d }
            if d.count > method.keyLen { return Data(d.suffix(method.keyLen)) }
            throw SSError.badPassword
        }

        if parts.count == 1 {
            return Keys(identityPSKs: [], userPSK: try decodePart(parts[0]))
        }
        var decoded: [Data] = []
        for p in parts {
            decoded.append(try decodePart(p))
        }
        let user = decoded.removeLast()
        return Keys(identityPSKs: decoded, userPSK: user)
    }

    static func sessionKey(psk: Data, salt: Data) -> Data {
        var material = Data()
        material.append(psk)
        material.append(salt)
        return Blake3.deriveKey(
            context: "shadowsocks 2022 session subkey",
            keyMaterial: material,
            length: psk.count
        )
    }

    /// SIP023: identity_subkey := derive_key("shadowsocks 2022 identity subkey", iPSK + salt)
    static func identitySubkey(iPSK: Data, salt: Data) -> Data {
        var material = Data()
        material.append(iPSK)
        material.append(salt)
        return Blake3.deriveKey(
            context: "shadowsocks 2022 identity subkey",
            keyMaterial: material,
            length: iPSK.count
        )
    }

    /// SIP023 TCP identity header: AES-ECB(identity_subkey, blake3(nextPSK)[0..<16])
    static func makeIdentityHeader(iPSK: Data, nextPSK: Data, salt: Data) throws -> Data {
        let subkey = identitySubkey(iPSK: iPSK, salt: salt)
        let nextHash = Blake3.hash(nextPSK)
        let plain = Data(nextHash.prefix(16))
        return try aesECBEncrypt(key: subkey, block: plain)
    }

    private static func aesECBEncrypt(key: Data, block: Data) throws -> Data {
        guard block.count == kCCBlockSizeAES128 else { throw SSError.crypto }
        var out = Data(count: kCCBlockSizeAES128)
        var moved = 0
        let status = out.withUnsafeMutableBytes { outBytes in
            block.withUnsafeBytes { inBytes in
                key.withUnsafeBytes { keyBytes in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyBytes.baseAddress, key.count,
                        nil,
                        inBytes.baseAddress, block.count,
                        outBytes.baseAddress, kCCBlockSizeAES128,
                        &moved
                    )
                }
            }
        }
        guard status == kCCSuccess, moved == kCCBlockSizeAES128 else { throw SSError.crypto }
        return out
    }

    final class AEAD {
        private let key: SymmetricKey
        private var counter: UInt64 = 0
        let tagLen = 16

        init(sessionKey: Data) {
            self.key = SymmetricKey(data: sessionKey)
        }

        func seal(_ plain: Data) throws -> Data {
            let nonce = makeNonce()
            defer { counter &+= 1 }
            let sealed = try AES.GCM.seal(plain, using: key, nonce: AES.GCM.Nonce(data: nonce))
            return sealed.ciphertext + sealed.tag
        }

        func open(_ data: Data) throws -> Data {
            guard data.count >= tagLen else { throw SSError.crypto }
            let nonce = makeNonce()
            defer { counter &+= 1 }
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: nonce),
                ciphertext: data.dropLast(tagLen),
                tag: data.suffix(tagLen)
            )
            return try AES.GCM.open(box, using: key)
        }

        private func makeNonce() -> Data {
            var n = Data(count: 12)
            var c = counter.littleEndian
            withUnsafeBytes(of: &c) { n.replaceSubrange(0..<8, with: $0) }
            return n
        }
    }

    struct ClientSession {
        let requestSalt: Data
        let encryptor: AEAD
        let wirePrefix: Data
        let userPSK: Data
    }

    static func beginClient(
        method: Method,
        password: String,
        host: String,
        port: Int,
        initialPayload: Data
    ) throws -> ClientSession {
        let keys = try parseKeys(password, method: method)
        let requestSalt = Data((0..<method.saltLen).map { _ in UInt8.random(in: 0...255) })

        var wire = Data()
        wire.append(requestSalt)

        // SIP023 EIH between salt and AEAD chunks.
        var chain = keys.identityPSKs
        chain.append(keys.userPSK)
        if chain.count >= 2 {
            for i in 0..<(chain.count - 1) {
                wire.append(try makeIdentityHeader(iPSK: chain[i], nextPSK: chain[i + 1], salt: requestSalt))
            }
        }

        let aead = AEAD(sessionKey: sessionKey(psk: keys.userPSK, salt: requestSalt))

        // SIP022: variable header must include initial payload OR non-zero padding.
        var paddingLen = 0
        var padding = Data()
        if initialPayload.isEmpty {
            paddingLen = Int.random(in: 1...64)
            padding = Data((0..<paddingLen).map { _ in UInt8.random(in: 0...255) })
        }

        var variable = ShadowsocksAEAD.encodeAddress(host: host, port: port)
        var padBE = UInt16(paddingLen).bigEndian
        withUnsafeBytes(of: &padBE) { variable.append(contentsOf: $0) }
        variable.append(padding)
        variable.append(initialPayload)

        // Fixed header length field = plaintext length of the next (variable) header chunk.
        var fixed = Data([0x00]) // client stream
        var ts = UInt64(Date().timeIntervalSince1970).bigEndian
        withUnsafeBytes(of: &ts) { fixed.append(contentsOf: $0) }
        var varLenBE = UInt16(variable.count).bigEndian
        withUnsafeBytes(of: &varLenBE) { fixed.append(contentsOf: $0) }

        wire.append(try aead.seal(fixed))
        wire.append(try aead.seal(variable))

        return ClientSession(
            requestSalt: requestSalt,
            encryptor: aead,
            wirePrefix: wire,
            userPSK: keys.userPSK
        )
    }

    static func sealChunks(_ aead: AEAD, _ data: Data) throws -> Data {
        var out = Data()
        let maxChunk = 0xFFFF
        var offset = 0
        while offset < data.count {
            let end = min(offset + maxChunk, data.count)
            let chunk = data.subdata(in: offset..<end)
            var lenBE = UInt16(chunk.count).bigEndian
            var lenData = Data()
            withUnsafeBytes(of: &lenBE) { lenData.append(contentsOf: $0) }
            out.append(try aead.seal(lenData))
            out.append(try aead.seal(chunk))
            offset = end
        }
        return out
    }

    /// Decrypt server response stream (SIP022 response framing).
    final class ServerReader {
        private let method: Method
        private let userPSK: Data
        private let requestSalt: Data
        private var aead: AEAD?
        private var buffer = Data()
        private var headerDone = false
        private var expectFirstPayload: Int?
        private var expectPayload: Int?
        private var afterFirstPayload = false

        init(method: Method, userPSK: Data, requestSalt: Data) {
            self.method = method
            self.userPSK = userPSK
            self.requestSalt = requestSalt
        }

        /// Returns plaintext payload; throws on crypto/handshake failure.
        /// `handshakeComplete` becomes true once fixed response header validated.
        @discardableResult
        func feed(_ data: Data, handshakeComplete: inout Bool) throws -> Data {
            buffer.append(data)
            defer { compactBufferIfNeeded() }
            if aead == nil {
                guard buffer.count >= method.saltLen else { return Data() }
                let responseSalt = Data(buffer.prefix(method.saltLen))
                buffer.removeFirst(method.saltLen)
                aead = AEAD(sessionKey: sessionKey(psk: userPSK, salt: responseSalt))
            }
            guard let aead else { return Data() }

            var out = Data()
            if !headerDone {
                let need = method.responseFixedPlainLen + aead.tagLen
                guard buffer.count >= need else { return Data() }
                let enc = Data(buffer.prefix(need))
                buffer.removeFirst(need)
                let plain = try aead.open(enc)
                guard plain.count == method.responseFixedPlainLen, plain[0] == 0x01 else {
                    throw SSError.handshake
                }
                let echoed = plain.subdata(in: 9..<(9 + method.saltLen))
                guard echoed == requestSalt else { throw SSError.handshake }
                let len = Int(plain[plain.count - 2]) << 8 | Int(plain[plain.count - 1])
                guard len <= 0xFFFF else { throw SSError.badLength }
                expectFirstPayload = len
                headerDone = true
                handshakeComplete = true
            }

            // After fixed header: first payload chunk (no length chunk), then length/payload pairs.
            if let firstLen = expectFirstPayload {
                if firstLen == 0 {
                    expectFirstPayload = nil
                    afterFirstPayload = true
                } else {
                    let need = firstLen + aead.tagLen
                    guard buffer.count >= need else { return out }
                    let enc = Data(buffer.prefix(need))
                    buffer.removeFirst(need)
                    out.append(try aead.open(enc))
                    expectFirstPayload = nil
                    afterFirstPayload = true
                }
            }

            guard afterFirstPayload else { return out }

            while true {
                if expectPayload == nil {
                    let need = 2 + aead.tagLen
                    guard buffer.count >= need else { break }
                    let encLen = Data(buffer.prefix(need))
                    buffer.removeFirst(need)
                    let lenPlain = try aead.open(encLen)
                    guard lenPlain.count == 2 else { throw SSError.badLength }
                    let len = Int(lenPlain[0]) << 8 | Int(lenPlain[1])
                    guard len > 0, len <= 0xFFFF else { throw SSError.badLength }
                    expectPayload = len
                }
                guard let payloadLen = expectPayload else { break }
                let need = payloadLen + aead.tagLen
                guard buffer.count >= need else { break }
                let enc = Data(buffer.prefix(need))
                buffer.removeFirst(need)
                out.append(try aead.open(enc))
                expectPayload = nil
            }
            return out
        }

        private func compactBufferIfNeeded() {
            if buffer.isEmpty {
                buffer.removeAll(keepingCapacity: false)
            } else if buffer.startIndex > 32 * 1024 {
                buffer = Data(buffer)
            }
        }

        func feed(_ data: Data) throws -> Data {
            var flag = false
            return try feed(data, handshakeComplete: &flag)
        }
    }
}
