import Darwin
import Foundation

/// Exchanges a synthetic IPv4 TCP stream through the same packet bridge and HEV used by the extension.
/// Neither endpoint is added to a real interface or route table.
enum PacketFlowTCPSmoke {
    static let destination = "192.0.2.10"
    private static let localIP: [UInt8] = [198, 18, 0, 1]
    private static let remoteIP: [UInt8] = [192, 0, 2, 10]
    private static let initialSequence: UInt32 = 1000

    static func run(socksPort: UInt16, request: Data, response: Data) throws {
        let peer = SyntheticPacketFlow()
        guard let bridge = PacketFlowHevBridge(packetFlow: peer) else {
            throw Failure("could not create the HEV socket pair")
        }
        bridge.start()
        let config = TunnelForwardingConfiguration.make(
            ipv4: "198.18.0.1", ipv6: "fd00:feed::1", socksPort: socksPort, socksBindHost: "127.0.0.1"
        )
        let workerDone = DispatchSemaphore(value: 0)
        Socks5Tunnel.run(withConfig: .string(content: config), fileDescriptor: bridge.hevFileDescriptor) { [bridge] _ in
            bridge.stop()
            workerDone.signal()
        }
        var didRequestStop = false
        defer {
            if !didRequestStop {
                Socks5Tunnel.quit()
                _ = workerDone.wait(timeout: .now() + 2)
            }
        }

        try peer.inject(segment(sequence: initialSequence, acknowledgement: 0, flags: 0x02))
        let synAck = try peer.receive { ($0.flags & 0x12) == 0x12 }
        guard synAck.acknowledgement == initialSequence + 1 else {
            throw Failure("HEV returned an incorrect TCP SYN acknowledgement")
        }
        let nextRemote = synAck.sequence + 1
        try peer.inject(segment(sequence: initialSequence + 1, acknowledgement: nextRemote, flags: 0x10))
        try peer.inject(segment(sequence: initialSequence + 1, acknowledgement: nextRemote, flags: 0x18, payload: request))
        let acknowledgement = initialSequence + 1 + UInt32(request.count)
        var nextSequence = nextRemote
        var received = Data()
        while received.count < response.count {
            let segment = try peer.receive { !$0.payload.isEmpty }
            guard segment.sequence == nextSequence, segment.acknowledgement == acknowledgement else {
                throw Failure("HEV returned an unexpected TCP data sequence")
            }
            received.append(segment.payload)
            nextSequence += UInt32(segment.payload.count)
            try peer.inject(self.segment(sequence: acknowledgement, acknowledgement: nextSequence, flags: 0x10))
        }
        guard received == response else { throw Failure("HEV did not relay the expected TCP response") }
        let counters = Socks5Tunnel.stats
        guard counters.up.bytes >= request.count, counters.down.bytes >= response.count else {
            throw Failure("HEV did not report bytes in both directions")
        }
        didRequestStop = true
        Socks5Tunnel.quit()
        guard workerDone.wait(timeout: .now() + 2) == .success else {
            throw Failure("HEV worker did not stop")
        }
    }

    static func verifyImmediateStop() throws {
        for _ in 0..<3 {
            let peer = SyntheticPacketFlow()
            guard let bridge = PacketFlowHevBridge(packetFlow: peer) else {
                throw Failure("could not create the HEV socket pair")
            }
            bridge.start()
            let config = TunnelForwardingConfiguration.make(
                ipv4: "198.18.0.1", ipv6: "fd00:feed::1", socksPort: 18889, socksBindHost: "127.0.0.1"
            )
            let done = DispatchSemaphore(value: 0)
            Socks5Tunnel.run(withConfig: .string(content: config), fileDescriptor: bridge.hevFileDescriptor) { [bridge] _ in
                bridge.stop()
                done.signal()
            }
            Socks5Tunnel.quit()
            guard done.wait(timeout: .now() + 2) == .success else {
                throw Failure("HEV worker did not stop when the tunnel was cancelled during startup")
            }
        }
    }

    private static func segment(sequence: UInt32, acknowledgement: UInt32, flags: UInt8,
                                payload: Data = Data()) -> Data {
        var tcp: [UInt8] = [0xe6, 0x79, 0x01, 0xbb] // 59001 → 443
        append(networkOrder: sequence, to: &tcp)
        append(networkOrder: acknowledgement, to: &tcp)
        tcp += [0x50, flags, 0xfa, 0xf0, 0, 0, 0, 0]
        tcp += payload
        let tcpLength = UInt16(tcp.count)
        var pseudoHeader = localIP + remoteIP + [0, UInt8(IPPROTO_TCP)]
        append(networkOrder: tcpLength, to: &pseudoHeader)
        setChecksum(in: &tcp, offset: 16, bytes: pseudoHeader + tcp)
        var ip: [UInt8] = [0x45, 0]
        append(networkOrder: UInt16(20) + tcpLength, to: &ip)
        ip += [0, 0, 0x40, 0, 64, UInt8(IPPROTO_TCP), 0, 0]
        ip += localIP + remoteIP
        setChecksum(in: &ip, offset: 10, bytes: ip)
        return Data(ip + tcp)
    }

    private static func append<T: FixedWidthInteger>(networkOrder value: T, to bytes: inout [UInt8]) {
        var networkValue = value.bigEndian
        withUnsafeBytes(of: &networkValue) { bytes.append(contentsOf: $0) }
    }

    private static func setChecksum(in packet: inout [UInt8], offset: Int, bytes: [UInt8]) {
        var sum: UInt32 = 0
        for index in stride(from: 0, to: bytes.count, by: 2) {
            sum += UInt32(bytes[index]) << 8
            if index + 1 < bytes.count { sum += UInt32(bytes[index + 1]) }
        }
        while sum >> 16 > 0 { sum = (sum & 0xffff) + (sum >> 16) }
        let checksum = ~UInt16(sum)
        packet[offset] = UInt8(checksum >> 8)
        packet[offset + 1] = UInt8(truncatingIfNeeded: checksum)
    }

    private struct Segment {
        let flags: UInt8
        let sequence: UInt32
        let acknowledgement: UInt32
        let payload: Data

        init?(packet: Data) {
            guard packet.count >= 40, packet[0] >> 4 == 4, packet[9] == IPPROTO_TCP else { return nil }
            let tcp = Int(packet[0] & 0x0f) * 4
            guard packet.count >= tcp + 20 else { return nil }
            let tcpLength = Int(packet[tcp + 12] >> 4) * 4
            guard tcpLength >= 20, packet.count >= tcp + tcpLength else { return nil }
            flags = packet[tcp + 13]
            sequence = Self.uint32(packet, tcp + 4)
            acknowledgement = Self.uint32(packet, tcp + 8)
            payload = Data(packet[(tcp + tcpLength)...])
        }

        private static func uint32(_ data: Data, _ offset: Int) -> UInt32 {
            data[offset..<offset + 4].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        }
    }

    private final class SyntheticPacketFlow: PacketFlowIO {
        private let channel = NSCondition()
        private var reader: (([Data], [NSNumber]) -> Void)?
        private var incoming: [Segment] = []

        func readPackets(completionHandler: @escaping ([Data], [NSNumber]) -> Void) {
            channel.lock()
            reader = completionHandler
            channel.broadcast()
            channel.unlock()
        }

        func writePackets(_ packets: [Data], withProtocols protocols: [NSNumber]) -> Bool {
            channel.lock()
            incoming.append(contentsOf: zip(packets, protocols).compactMap { packet, family in
                family.intValue == AF_INET ? Segment(packet: packet) : nil
            })
            channel.broadcast()
            channel.unlock()
            return true
        }

        func inject(_ packet: Data) throws {
            channel.lock()
            let deadline = Date().addingTimeInterval(3)
            while reader == nil, channel.wait(until: deadline) {}
            guard let read = reader else {
                channel.unlock()
                throw Failure("packet bridge stopped reading input")
            }
            reader = nil
            channel.unlock()
            read([packet], [NSNumber(value: AF_INET)])
        }

        func receive(_ matches: (Segment) -> Bool) throws -> Segment {
            channel.lock()
            defer { channel.unlock() }
            let deadline = Date().addingTimeInterval(5)
            repeat {
                if let index = incoming.firstIndex(where: matches) {
                    let packet = incoming[index]
                    incoming.removeFirst(index + 1)
                    return packet
                }
            } while channel.wait(until: deadline)
            throw Failure("timed out waiting for a TCP response from HEV")
        }
    }

    private struct Failure: Error, CustomStringConvertible {
        let description: String
        init(_ message: String) { description = message }
    }
}
