import Foundation
import NetworkExtension
import Darwin

protocol PacketFlowIO: AnyObject {
    func readPackets(completionHandler: @escaping ([Data], [NSNumber]) -> Void)
    func writePackets(_ packets: [Data], withProtocols protocols: [NSNumber]) -> Bool
}

extension NEPacketTunnelFlow: PacketFlowIO {}

/// Bridges `NEPacketTunnelFlow` ↔ a SOCK_DGRAM socketpair end that speaks Darwin utun
/// framing (`uint32_t af` + IP packet). Use when KVC cannot expose packetFlow's real FD
/// and getsockopt utun scanning would attach hev to the wrong interface.
final class PacketFlowHevBridge {
    private let packetFlow: PacketFlowIO
    private let dnsHandler: TunnelDNSHandler?
    private let flowEnd: Int32
    private let ioQueue = DispatchQueue(label: "dev.superv.app.tun-bridge")
    private var running = false
    private var didStart = false
    private var source: DispatchSourceRead?
    private var readBuffer = [UInt8](repeating: 0, count: 16 * 1024)
    private var writeBuffer = [UInt8](repeating: 0, count: 16 * 1024)
    private(set) var toHevPackets: Int = 0
    private(set) var fromHevPackets: Int = 0
    private(set) var tcpSynSeen: Int = 0
    private(set) var lastSynDest: String = ""
    private(set) var v4TCP: Int = 0
    private(set) var v4UDP: Int = 0
    private(set) var v4Other: Int = 0
    private(set) var v6TCP: Int = 0
    private(set) var v6UDP: Int = 0
    private(set) var v6Other: Int = 0

    /// hevEnd is the FD to pass into Socks5Tunnel.run; caller must not close it while hev runs.
    let hevFileDescriptor: Int32

    init?(packetFlow: PacketFlowIO, dnsHandler: TunnelDNSHandler? = nil) {
        var fds: [Int32] = [0, 0]
        // Prefer SEQPACKET (record boundaries, utun-like). Fall back to DGRAM.
        var rc = fds.withUnsafeMutableBufferPointer { buf in
            socketpair(AF_UNIX, SOCK_SEQPACKET, 0, buf.baseAddress)
        }
        if rc != 0 {
            rc = fds.withUnsafeMutableBufferPointer { buf in
                socketpair(AF_UNIX, SOCK_DGRAM, 0, buf.baseAddress)
            }
        }
        guard rc == 0 else { return nil }
        var on: Int32 = 1
        setsockopt(fds[0], SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout.size(ofValue: on)))
        setsockopt(fds[1], SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout.size(ofValue: on)))
        // Keep socketpair kernel buffers compact on iOS to stay well under the 50 MB NE limit.
        #if os(iOS)
        var bufSize: Int32 = 128 * 1024
        #else
        var bufSize: Int32 = 512 * 1024
        #endif
        setsockopt(fds[0], SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout.size(ofValue: bufSize)))
        setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout.size(ofValue: bufSize)))
        setsockopt(fds[1], SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout.size(ofValue: bufSize)))
        setsockopt(fds[1], SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout.size(ofValue: bufSize)))

        self.packetFlow = packetFlow
        self.dnsHandler = dnsHandler
        self.flowEnd = fds[0]
        self.hevFileDescriptor = fds[1]
    }

    deinit {
        // The HEV runner retains the bridge until it returns. HEV does not close an external fd.
        close(hevFileDescriptor)
        if !didStart { close(flowEnd) }
        source?.cancel()
    }

    func start() {
        let fl = fcntl(flowEnd, F_GETFL, 0)
        _ = fcntl(flowEnd, F_SETFL, fl | O_NONBLOCK)
        let source = DispatchSource.makeReadSource(fileDescriptor: flowEnd, queue: ioQueue)
        source.setEventHandler { [weak self] in
            guard let self, self.running else { return }
            self.drainHevToFlow()
        }
        let flowEnd = self.flowEnd
        source.setCancelHandler { close(flowEnd) }
        ioQueue.sync {
            running = true
            didStart = true
            self.source = source
            source.resume()
            pumpFlowToHev()
        }
        NSLog("SuperV PacketFlowHevBridge started hevFD=%d flowFD=%d", hevFileDescriptor, flowEnd)
    }

    func stop() {
        ioQueue.async {
            self.running = false
            self.source?.cancel()
            self.source = nil
        }
    }

    /// NEPacketTunnelFlow → hev (prepend Darwin utun AF header).
    private func pumpFlowToHev() {
        guard running else { return }
        packetFlow.readPackets { [weak self] packets, protocols in
            self?.ioQueue.async { [weak self] in
                guard let self, self.running else { return }
                autoreleasepool {
                    for (packet, protocolNumber) in zip(packets, protocols) {
                        self.noteOutbound(packet)
                        if let dnsHandler = self.dnsHandler,
                           protocolNumber.int32Value == AF_INET,
                           dnsHandler.handleIPv4Packet(packet, writeReply: { [weak self] reply in
                               self?.ioQueue.async { [weak self] in
                                   guard let self, self.running else { return }
                                   _ = self.packetFlow.writePackets([reply], withProtocols: [NSNumber(value: AF_INET)])
                               }
                           }) {
                            continue
                        }
                        // HEV strips the Darwin AF header before handing the IP payload to lwIP.
                        let frameLen = 4 + packet.count
                        if self.writeBuffer.count < frameLen {
                            self.writeBuffer = [UInt8](repeating: 0, count: frameLen)
                        }
                        var addressFamily = protocolNumber.uint32Value
                        withUnsafeBytes(of: &addressFamily) { afBytes in
                            self.writeBuffer.replaceSubrange(0..<4, with: afBytes)
                        }
                        packet.copyBytes(to: &self.writeBuffer[4], count: packet.count)
                        let written = self.writeBuffer.withUnsafeBytes { raw -> Int in
                            guard let base = raw.baseAddress else { return -1 }
                            return Darwin.write(self.flowEnd, base, frameLen)
                        }
                        if written > 0 {
                            self.toHevPackets += 1
                        } else if errno != EAGAIN && errno != EWOULDBLOCK {
                            NSLog("SuperV PacketFlowHevBridge write errno=%d len=%d", errno, frameLen)
                        }
                    }
                }
                self.pumpFlowToHev()
            }
        }
    }

    /// hev → NEPacketTunnelFlow (strip Darwin utun AF header).
    private func drainHevToFlow() {
        autoreleasepool {
            var packets: [Data] = []
            var protos: [NSNumber] = []
            packets.reserveCapacity(32)
            protos.reserveCapacity(32)
            while true {
                let n = readBuffer.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    return Darwin.read(flowEnd, base, raw.count)
                }
                if n <= 0 { break }
                guard n > 4 else { continue }
                let af = readBuffer.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
                let payload = Data(readBuffer[4..<n])
                packets.append(payload)
                protos.append(NSNumber(value: af == UInt32(AF_INET6) ? AF_INET6 : AF_INET))
                fromHevPackets += 1
                if packets.count >= 32 { break }
            }
            if !packets.isEmpty {
                packetFlow.writePackets(packets, withProtocols: protos)
            }
        }
    }

    private func noteOutbound(_ packet: Data) {
        // Classify every IP datagram so syn=0 is diagnosable (UDP/ICMP vs missing TCP).
        guard packet.count >= 20 else { return }
        let ver = packet[0] >> 4
        if ver == 4 {
            let ihl = Int(packet[0] & 0x0f) * 4
            let proto = packet.count > 9 ? packet[9] : 0
            switch proto {
            case 6:
                v4TCP += 1
                guard packet.count >= ihl + 14 else { break }
                let flags = packet[ihl + 13]
                if (flags & 0x02) != 0 {
                    tcpSynSeen += 1
                    let dst = (0..<4).map { String(packet[16 + $0]) }.joined(separator: ".")
                    let dport = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
                    lastSynDest = "\(dst):\(dport)"
                }
            case 17: v4UDP += 1
            default: v4Other += 1
            }
        } else if ver == 6 {
            guard packet.count >= 40 else { return }
            let next = packet[6]
            switch next {
            case 6:
                v6TCP += 1
                if packet.count >= 60 {
                    let flags = packet[53]
                    if (flags & 0x02) != 0 {
                        tcpSynSeen += 1
                        let dport = (UInt16(packet[40 + 2]) << 8) | UInt16(packet[40 + 3])
                        lastSynDest = "v6:\(dport)"
                    }
                }
            case 17: v6UDP += 1
            default: v6Other += 1
            }
        } else {
            return
        }

    }

    var protoSummary: String {
        let base = "v4t/u/o=\(v4TCP)/\(v4UDP)/\(v4Other) v6t/u/o=\(v6TCP)/\(v6UDP)/\(v6Other)"
        if let dns = dnsHandler?.summary {
            return "\(base) \(dns)"
        }
        return base
    }
}
