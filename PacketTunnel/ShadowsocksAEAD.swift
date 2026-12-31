import Foundation
import CryptoKit
import CommonCrypto

/// Minimal Shadowsocks AEAD TCP client (SIP004).
/// Ciphers: aes-128-gcm / aes-192-gcm / aes-256-gcm / chacha20-ietf-poly1305
enum ShadowsocksAEAD {
    enum Cipher: String {
        case aes128gcm = "aes-128-gcm"
        case aes192gcm = "aes-192-gcm"
        case aes256gcm = "aes-256-gcm"
        case chacha20IetfPoly1305 = "chacha20-ietf-poly1305"

        init?(name: String) {
            let n = name.lowercased()
            if n == "chacha20-poly1305" {
                self = .chacha20IetfPoly1305
                return
            }
            self.init(rawValue: n)
        }

        var keyLen: Int {
            switch self {
            case .aes128gcm: return 16
            case .aes192gcm: return 24
            case .aes256gcm, .chacha20IetfPoly1305: return 32
            }
        }

        var saltLen: Int { keyLen }
        var tagLen: Int { 16 }
        var nonceLen: Int { 12 }
    }

    static func masterKey(password: String, cipher: Cipher) -> Data {
        evpBytesToKey(password: Data(password.utf8), keyLen: cipher.keyLen)
    }

    static func subkey(masterKey: Data, salt: Data) -> Data {
        hkdfSHA1(ikm: masterKey, salt: salt, info: Data("ss-subkey".utf8), length: masterKey.count)
    }

    static func encodeAddress(host: String, port: Int) -> Data {
        var out = Data()
        if let addr = IPv4Address(host) {
            out.append(0x01)
            out.append(contentsOf: addr.rawValue)
        } else if let addr = IPv6Address(host) {
            out.append(0x04)
            out.append(contentsOf: addr.rawValue)
        } else {
            let utf = Data(host.utf8)
            out.append(0x03)
            out.append(UInt8(utf.count))
            out.append(utf)
        }
        out.append(UInt8((port >> 8) & 0xff))
        out.append(UInt8(port & 0xff))
        return out
    }

    // MARK: - AEAD seal / open

    final class Encryptor {
        private let cipher: Cipher
        private let key: SymmetricKey
        private var nonceCounter: UInt64 = 0
        private(set) var salt: Data

        init(cipher: Cipher, masterKey: Data) {
            self.cipher = cipher
            self.salt = Data((0..<cipher.saltLen).map { _ in UInt8.random(in: 0...255) })
            let sk = ShadowsocksAEAD.subkey(masterKey: masterKey, salt: salt)
            self.key = SymmetricKey(data: sk)
        }

        func seal(_ plaintext: Data) throws -> Data {
            guard !plaintext.isEmpty else { return Data() }
            // SIP004 caps each AEAD payload chunk at 0x3FFF (16383) bytes.
            let maxChunk = 0x3FFF
            var out = Data()
            var offset = 0
            while offset < plaintext.count {
                let end = min(offset + maxChunk, plaintext.count)
                let slice = plaintext.subdata(in: offset..<end)
                var lenBE = UInt16(slice.count).bigEndian
                let lenData = Data(bytes: &lenBE, count: 2)
                out.append(try sealChunk(lenData))
                out.append(try sealChunk(slice))
                offset = end
            }
            return out
        }

        private func sealChunk(_ plaintext: Data) throws -> Data {
            let nonce = makeNonce()
            defer { nonceCounter &+= 1 }
            switch cipher {
            case .aes128gcm, .aes192gcm, .aes256gcm:
                let sealed = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: nonce))
                // CryptoKit combines ciphertext+tag when combined is available
                guard let combined = sealed.combined else {
                    return sealed.ciphertext + sealed.tag
                }
                // combined = nonce|ciphertext|tag — strip leading nonce
                return combined.dropFirst(nonce.count)
            case .chacha20IetfPoly1305:
                let sealed = try ChaChaPoly.seal(plaintext, using: key, nonce: ChaChaPoly.Nonce(data: nonce))
                return sealed.ciphertext + sealed.tag
            }
        }

        private func makeNonce() -> Data {
            var n = Data(count: 12)
            var c = nonceCounter.littleEndian
            withUnsafeBytes(of: &c) { n.replaceSubrange(0..<8, with: $0) }
            return n
        }
    }

    final class Decryptor {
        private let cipher: Cipher
        private let key: SymmetricKey
        private var nonceCounter: UInt64 = 0
        private var buffer = Data()
        private var expectPayloadLen: Int?

        init(cipher: Cipher, masterKey: Data, salt: Data) {
            self.cipher = cipher
            let sk = ShadowsocksAEAD.subkey(masterKey: masterKey, salt: salt)
            self.key = SymmetricKey(data: sk)
        }

        func feed(_ data: Data) throws -> Data {
            buffer.append(data)
            var out = Data()
            while true {
                if expectPayloadLen == nil {
                    let need = 2 + cipher.tagLen
                    guard buffer.count >= need else { break }
                    let chunk = buffer.prefix(need)
                    let plain = try openChunk(Data(chunk))
                    buffer.removeFirst(need)
                    guard plain.count == 2 else { throw SSError.badLength }
                    let len = Int(plain[0]) << 8 | Int(plain[1])
                    guard len > 0, len <= 0x3fff else { throw SSError.badLength }
                    expectPayloadLen = len
                }
                guard let payloadLen = expectPayloadLen else { break }
                let need = payloadLen + cipher.tagLen
                guard buffer.count >= need else { break }
                let chunk = buffer.prefix(need)
                let plain = try openChunk(Data(chunk))
                buffer.removeFirst(need)
                expectPayloadLen = nil
                out.append(plain)
            }
            return out
        }

        private func openChunk(_ data: Data) throws -> Data {
            let nonce = makeNonce()
            defer { nonceCounter &+= 1 }
            let tagLen = cipher.tagLen
            guard data.count >= tagLen else { throw SSError.shortChunk }
            let ciphertext = data.dropLast(tagLen)
            let tag = data.suffix(tagLen)
            switch cipher {
            case .aes128gcm, .aes192gcm, .aes256gcm:
                let box = try AES.GCM.SealedBox(
                    nonce: AES.GCM.Nonce(data: nonce),
                    ciphertext: ciphertext,
                    tag: tag
                )
                return try AES.GCM.open(box, using: key)
            case .chacha20IetfPoly1305:
                let box = try ChaChaPoly.SealedBox(
                    nonce: ChaChaPoly.Nonce(data: nonce),
                    ciphertext: ciphertext,
                    tag: tag
                )
                return try ChaChaPoly.open(box, using: key)
            }
        }

        private func makeNonce() -> Data {
            var n = Data(count: 12)
            var c = nonceCounter.littleEndian
            withUnsafeBytes(of: &c) { n.replaceSubrange(0..<8, with: $0) }
            return n
        }
    }

    enum SSError: Error {
        case badLength
        case shortChunk
        case unsupportedCipher
        case missingPassword
    }

    // MARK: - Key derivation

    private static func evpBytesToKey(password: Data, keyLen: Int) -> Data {
        var derived = Data()
        var block = Data()
        while derived.count < keyLen {
            var md = Data()
            md.append(block)
            md.append(password)
            block = md5(md)
            derived.append(block)
        }
        return derived.prefix(keyLen)
    }

    private static func md5(_ data: Data) -> Data {
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        data.withUnsafeBytes { ptr in
            _ = CC_MD5(ptr.baseAddress, CC_LONG(data.count), &digest)
        }
        return Data(digest)
    }

    private static func hkdfSHA1(ikm: Data, salt: Data, info: Data, length: Int) -> Data {
        // HKDF-Extract + Expand with SHA1 (Shadowsocks AEAD)
        let prk = hmacSHA1(key: salt.isEmpty ? Data(count: 20) : salt, data: ikm)
        var okm = Data()
        var previous = Data()
        var counter: UInt8 = 1
        while okm.count < length {
            var input = Data()
            input.append(previous)
            input.append(info)
            input.append(counter)
            previous = hmacSHA1(key: prk, data: input)
            okm.append(previous)
            counter &+= 1
        }
        return okm.prefix(length)
    }

    private static func hmacSHA1(key: Data, data: Data) -> Data {
        var result = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        key.withUnsafeBytes { keyPtr in
            data.withUnsafeBytes { dataPtr in
                CCHmac(
                    CCHmacAlgorithm(kCCHmacAlgSHA1),
                    keyPtr.baseAddress,
                    key.count,
                    dataPtr.baseAddress,
                    data.count,
                    &result
                )
            }
        }
        return Data(result)
    }
}

private struct IPv4Address {
    let rawValue: Data
    init?(_ host: String) {
        var addr = in_addr()
        guard inet_pton(AF_INET, host, &addr) == 1 else { return nil }
        rawValue = withUnsafeBytes(of: addr.s_addr) { Data($0) }
    }
}

private struct IPv6Address {
    let rawValue: Data
    init?(_ host: String) {
        var addr = in6_addr()
        guard inet_pton(AF_INET6, host, &addr) == 1 else { return nil }
        rawValue = withUnsafeBytes(of: addr) { Data($0) }
    }
}
