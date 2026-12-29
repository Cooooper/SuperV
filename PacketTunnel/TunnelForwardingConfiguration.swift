enum TunnelForwardingConfiguration {
    #if os(iOS)
    /// Keep iOS Network Extension well below the 50 MB Jetsam per-process-limit.
    static let tunnelMTU = 1500
    #else
    static let tunnelMTU = 9000
    #endif

    static func make(ipv4: String, ipv6: String, socksPort: UInt16, socksBindHost: String) -> String {
        #if os(iOS)
        // hev allocates task-stack-size + tcp-buffer-size per active session.
        // 32 KB stack + 16 KB buffer × max 256 sessions stays well inside the 50 MB NE limit.
        """
        tunnel:
          mtu: \(tunnelMTU)
          ipv4: \(ipv4)
          ipv6: '\(ipv6)'
        socks5:
          port: \(socksPort)
          address: \(socksBindHost)
          udp: 'tcp'
        misc:
          task-stack-size: 32768
          tcp-buffer-size: 16384
          max-session-count: 256
          connect-timeout: 5000
          read-write-timeout: 60000
          log-file: stderr
          log-level: warn
          limit-nofile: 1024
        """
        #else
        """
        tunnel:
          mtu: \(tunnelMTU)
          ipv4: \(ipv4)
          ipv6: '\(ipv6)'
        socks5:
          port: \(socksPort)
          address: \(socksBindHost)
          udp: 'tcp'
        misc:
          task-stack-size: 81920
          tcp-buffer-size: 32768
          max-session-count: 1024
          connect-timeout: 8000
          read-write-timeout: 60000
          log-file: stderr
          log-level: warn
          limit-nofile: 65535
        """
        #endif
    }
}
