import Foundation
import CommonCrypto
import Network
import Security

/// Pure-Swift Trojan protocol encoder/decoder and TLS parameter builder.
/// Wire format (RFC / trojan-gfw):
///   hex(SHA224(password)) [56 bytes ASCII] + "\r\n" +
///   CMD [1 byte: 0x01 CONNECT / 0x03 UDP ASSOCIATE] +
///   ATYP + DST.ADDR + DST.PORT (SOCKS5 address format) + "\r\n" +
///   Payload...
enum TrojanProtocol {
    static let crlf = Data([0x0D, 0x0A])

    /// Lowercase 56-character hex digest of SHA-224(password).
    static func passwordHash(_ password: String) -> String {
        let input = Data(password.utf8)
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA224_DIGEST_LENGTH))
        input.withUnsafeBytes { raw in
            _ = CC_SHA224(raw.baseAddress, CC_LONG(input.count), &digest)
        }
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    static func encodeRequest(
        password: String,
        host: String,
        port: Int,
        command: UInt8 = 0x01,
        initialPayload: Data = Data()
    ) -> Data {
        var out = Data()
        out.reserveCapacity(56 + 2 + 1 + host.utf8.count + 8 + 2 + initialPayload.count)
        out.append(Data(passwordHash(password).utf8))
        out.append(crlf)
        out.append(command)
        out.append(ShadowsocksAEAD.encodeAddress(host: host, port: port))
        out.append(crlf)
        if !initialPayload.isEmpty {
            out.append(initialPayload)
        }
        return out
    }

    struct ParsedRequest: Equatable {
        let passwordHash: String
        let command: UInt8
        let host: String
        let port: Int
        let payload: Data
    }

    static func parseRequest(_ data: Data) -> ParsedRequest? {
        let bytes = [UInt8](data)
        // 56-byte hash + CRLF + cmd(1) + atyp(1) + min addr/port + CRLF
        guard bytes.count >= 56 + 2 + 1 + 4 + 2 else { return nil }
        guard bytes[56] == 0x0D, bytes[57] == 0x0A else { return nil }
        guard let hash = String(bytes: bytes[0..<56], encoding: .ascii) else { return nil }
        let cmd = bytes[58]
        let atyp = bytes[59]
        var pos = 60
        let host: String
        switch atyp {
        case 0x01:
            guard bytes.count >= pos + 4 + 2 + 2 else { return nil }
            host = (0..<4).map { String(bytes[pos + $0]) }.joined(separator: ".")
            pos += 4
        case 0x03:
            guard bytes.count > pos else { return nil }
            let len = Int(bytes[pos]); pos += 1
            guard bytes.count >= pos + len + 2 + 2 else { return nil }
            guard let domain = String(bytes: bytes[pos..<(pos + len)], encoding: .utf8) else { return nil }
            host = domain
            pos += len
        case 0x04:
            guard bytes.count >= pos + 16 + 2 + 2 else { return nil }
            let raw = Array(bytes[pos..<(pos + 16)])
            host = stride(from: 0, to: 16, by: 2).map { i in
                String(format: "%02x%02x", raw[i], raw[i + 1])
            }.joined(separator: ":")
            pos += 16
        default:
            return nil
        }
        let port = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1])
        pos += 2
        guard bytes.count >= pos + 2, bytes[pos] == 0x0D, bytes[pos + 1] == 0x0A else { return nil }
        pos += 2
        let payload = pos < bytes.count ? Data(bytes[pos...]) : Data()
        return ParsedRequest(passwordHash: hash, command: cmd, host: host, port: port, payload: payload)
    }

    static func tlsParameters(
        sni: String,
        skipCertVerify: Bool,
        queue: DispatchQueue,
        interface: NWInterface.InterfaceType? = nil
    ) -> NWParameters {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, sni)
        if skipCertVerify {
            sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, _, complete in
                complete(true)
            }, queue)
        }
        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        params.prohibitExpensivePaths = false
        params.prohibitConstrainedPaths = false
        if let interface {
            params.requiredInterfaceType = interface
        }
        return params
    }
}
