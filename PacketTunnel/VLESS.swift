import Foundation
import Darwin
import Network
import Security

/// Pure-Swift VLESS v0 protocol encoder/decoder and TLS transport helper.
/// Wire format (Xray/v2ray VLESS v0):
///   Request:
///     VER(1B = 0x00) + UUID(16B) + ADDONS_LEN(1B = 0x00) +
///     CMD(1B: 0x01 TCP / 0x02 UDP) + PORT(2B big-endian) +
///     ATYP(1B: 0x01 IPv4 / 0x02 len+Domain / 0x03 IPv6) + ADDR + PAYLOAD
///   Response:
///     VER(1B = 0x00) + ADDONS_LEN(1B) + ADDONS(ADDONS_LEN B) + PAYLOAD
enum VLESSProtocol {
    enum Error: Swift.Error, LocalizedError {
        case invalidUUID(String)
        case invalidResponseVersion(UInt8)
        case invalidHost(String)

        var errorDescription: String? {
            switch self {
            case .invalidUUID(let raw): return "无效的 VLESS UUID: \(raw)"
            case .invalidResponseVersion(let v): return "不支持的 VLESS 响应版本: \(v)"
            case .invalidHost(let h): return "无效的目标地址: \(h)"
            }
        }
    }

    static func parseUUIDBytes(_ raw: String) -> Data? {
        guard let uuid = UUID(uuidString: raw.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return nil
        }
        var u = uuid.uuid
        return withUnsafeBytes(of: &u) { Data($0) }
    }

    /// Note VLESS address type codes differ from SOCKS5:
    /// 0x01 = IPv4, 0x02 = Domain (1B len + bytes), 0x03 = IPv6.
    static func encodeAddress(host: String) throws -> Data {
        var out = Data()
        var ipv4 = in_addr()
        if inet_pton(AF_INET, host, &ipv4) == 1 {
            out.append(0x01)
            withUnsafeBytes(of: &ipv4) { out.append(contentsOf: $0) }
            return out
        }
        var ipv6 = in6_addr()
        let cleaned = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if inet_pton(AF_INET6, cleaned, &ipv6) == 1 {
            out.append(0x03)
            withUnsafeBytes(of: &ipv6) { out.append(contentsOf: $0) }
            return out
        }
        let domainBytes = Data(cleaned.utf8)
        guard !domainBytes.isEmpty, domainBytes.count <= 255 else {
            throw Error.invalidHost(host)
        }
        out.append(0x02)
        out.append(UInt8(domainBytes.count))
        out.append(domainBytes)
        return out
    }

    static func encodeRequest(
        uuid: String,
        host: String,
        port: Int,
        command: UInt8 = 0x01,
        initialPayload: Data = Data()
    ) throws -> Data {
        guard let uuidBytes = parseUUIDBytes(uuid) else {
            throw Error.invalidUUID(uuid)
        }
        let addr = try encodeAddress(host: host)
        var out = Data()
        out.reserveCapacity(1 + 16 + 1 + 1 + 2 + addr.count + initialPayload.count)
        out.append(0x00) // version 0
        out.append(uuidBytes)
        out.append(0x00) // addons length = 0
        out.append(command)
        out.append(UInt8((port >> 8) & 0xFF))
        out.append(UInt8(port & 0xFF))
        out.append(addr)
        if !initialPayload.isEmpty {
            out.append(initialPayload)
        }
        return out
    }

    struct ParsedRequest: Equatable {
        let version: UInt8
        let uuid: UUID
        let command: UInt8
        let host: String
        let port: Int
        let payload: Data
    }

    static func parseRequest(_ data: Data) -> ParsedRequest? {
        let bytes = [UInt8](data)
        guard bytes.count >= 22 else { return nil }
        let version = bytes[0]
        guard version == 0x00 else { return nil }
        let uuidTuple: uuid_t = (
            bytes[1], bytes[2], bytes[3], bytes[4],
            bytes[5], bytes[6], bytes[7], bytes[8],
            bytes[9], bytes[10], bytes[11], bytes[12],
            bytes[13], bytes[14], bytes[15], bytes[16]
        )
        let uuid = UUID(uuid: uuidTuple)
        let addonsLen = Int(bytes[17])
        var pos = 18 + addonsLen
        guard bytes.count >= pos + 4 else { return nil }
        let cmd = bytes[pos]; pos += 1
        let port = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1]); pos += 2
        let atyp = bytes[pos]; pos += 1
        let host: String
        switch atyp {
        case 0x01:
            guard bytes.count >= pos + 4 else { return nil }
            host = (0..<4).map { String(bytes[pos + $0]) }.joined(separator: ".")
            pos += 4
        case 0x02:
            guard bytes.count > pos else { return nil }
            let len = Int(bytes[pos]); pos += 1
            guard bytes.count >= pos + len else { return nil }
            guard let domain = String(bytes: bytes[pos..<(pos + len)], encoding: .utf8) else { return nil }
            host = domain
            pos += len
        case 0x03:
            guard bytes.count >= pos + 16 else { return nil }
            let raw = Array(bytes[pos..<(pos + 16)])
            host = stride(from: 0, to: 16, by: 2).map { i in
                String(format: "%02x%02x", raw[i], raw[i + 1])
            }.joined(separator: ":")
            pos += 16
        default:
            return nil
        }
        let payload = pos < bytes.count ? Data(bytes[pos...]) : Data()
        return ParsedRequest(version: version, uuid: uuid, command: cmd, host: host, port: port, payload: payload)
    }

    /// Stateful response header stripper that tolerates arbitrary TCP fragmentation.
    final class ResponseReader {
        private var headerDone = false
        private var buffer = Data()

        var isHeaderComplete: Bool { headerDone }

        func feed(_ chunk: Data) throws -> Data {
            if headerDone { return chunk }
            buffer.append(chunk)
            guard buffer.count >= 2 else { return Data() }
            let ver = buffer[buffer.startIndex]
            guard ver == 0x00 else { throw Error.invalidResponseVersion(ver) }
            let addonsLen = Int(buffer[buffer.index(after: buffer.startIndex)])
            let headerLen = 2 + addonsLen
            guard buffer.count >= headerLen else { return Data() }
            headerDone = true
            let rest = buffer.count > headerLen ? Data(buffer.dropFirst(headerLen)) : Data()
            buffer.removeAll(keepingCapacity: false)
            return rest
        }
    }

    static func transportParameters(
        node: ProxyNode,
        queue: DispatchQueue,
        interface: NWInterface.InterfaceType? = nil
    ) -> NWParameters {
        let params: NWParameters
        if node.tls {
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, node.effectiveSNI)
            if node.skipCertVerify {
                sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, _, complete in
                    complete(true)
                }, queue)
            }
            params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        } else {
            params = .tcp
        }
        params.prohibitExpensivePaths = false
        params.prohibitConstrainedPaths = false
        if let interface {
            params.requiredInterfaceType = interface
        }
        return params
    }
}
