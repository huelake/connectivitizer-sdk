import Darwin
import ExpoModulesCore
import Foundation

/**
 What a phone app needs for peer-to-peer sessions and React Native does not have: UDP sockets, and
 the phone's own addresses. The SDK's JavaScript does everything else (STUN, hole punching, KCP,
 encryption); this module only moves datagrams and reads the network configuration. The same module
 as the Android one (android/…/ConnectivitizerNativeModule.kt), with the same functions and events.
 */
public class ConnectivitizerNativeModule: Module {
  private let lock = NSLock()
  private var sockets: [Int: UdpSocket] = [:]
  private var nextId = 1
  private let queue = DispatchQueue(label: "com.huelake.connectivitizer.udp")

  public func definition() -> ModuleDefinition {
    Name("ConnectivitizerNative")

    Events("onUdpMessage")

    /**
     A UDP socket on a port the system picks. It is dual-stack (IPv4 peers are reached as
     IPv4-mapped IPv6 addresses), and reports the port it is really bound to, which the SDK
     announces to the peer.
     */
    AsyncFunction("udpBind") { () throws -> [String: Any] in
      let (fd, ipv6) = try Self.openSocket()
      let id: Int = self.lock.locked {
        let id = self.nextId
        self.nextId += 1
        return id
      }
      let socket = UdpSocket(id: id, fd: fd, ipv6: ipv6, queue: self.queue) { [weak self] host, port, data in
        // Events go over React Native's event emitter, which does not turn Data into a Uint8Array:
        // base64, which the JavaScript side accepts as well.
        self?.sendEvent("onUdpMessage", ["id": id, "data": data.base64EncodedString(), "host": host, "port": port])
      } onFailure: { [weak self] in
        self?.remove(id)?.close()
      }
      let port = try socket.localPort()
      self.lock.locked { self.sockets[id] = socket }
      socket.start()
      return ["id": id, "port": port, "ipv6": ipv6]
    }

    /** Sends one datagram. Hosts are IP addresses, never names: nothing is resolved here. */
    Function("udpSend") { (id: Int, data: Data, host: String, port: Int) in
      // No route (for example IPv6 on a network without it), or the socket is closing. UDP is best
      // effort; the SDK's probes and KCP retransmissions cope with lost datagrams.
      if let socket = self.lock.locked({ self.sockets[id] }) {
        socket.send(data, host: host, port: port)
      }
    }

    Function("udpClose") { (id: Int) in
      if let socket = self.remove(id) {
        socket.close()
      }
    }

    /**
     The phone's own addresses, offered to a device as places to reach the phone directly:
      - the IPv4 address in its Wi-Fi (or Ethernet), for a device in the same network;
      - its global IPv6 addresses, on Wi-Fi and on mobile data. IPv6 has no NAT, so a device at home
        can be reached from mobile data where IPv4 has to go through the carrier's NAT.
     VPNs (utun, ipsec, ppp) and the phone's own hotspot are skipped, as on Android.
     */
    AsyncFunction("getLocalAddressesAsync") { () -> [String] in
      let (ipv4, ipv6) = Self.interfaceAddresses()
      // First the address the phone sends from: only a few are announced, and the firewalls on the way
      // open only for that one (docs/protocol, 6.3). Only if it belongs to Wi-Fi or mobile data, not a VPN.
      var ordered: [String] = []
      if let outgoing = Self.outgoingIpv6(), ipv6.contains(outgoing) {
        ordered.append(outgoing)
      }
      ordered += ipv6
      return Array(Self.distinct(ipv4).prefix(2)) + Array(Self.distinct(ordered).prefix(4))
    }

    OnDestroy {
      let all = self.lock.locked { () -> [UdpSocket] in
        let all = Array(self.sockets.values)
        self.sockets.removeAll()
        return all
      }
      all.forEach { $0.close() }
    }
  }

  private func remove(_ id: Int) -> UdpSocket? {
    lock.locked { sockets.removeValue(forKey: id) }
  }

  // MARK: sockets

  private static func openSocket() throws -> (Int32, Bool) {
    var fd = Darwin.socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
    var ipv6 = true
    if fd >= 0 {
      var off: Int32 = 0
      setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, socklen_t(MemoryLayout<Int32>.size))
      var address = sockaddr_in6()
      address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
      address.sin6_family = sa_family_t(AF_INET6)
      address.sin6_addr = in6addr_any
      if bindAny(fd, &address) != 0 {
        Darwin.close(fd)
        fd = -1
      }
    }
    if fd < 0 {
      // No IPv6 stack: an IPv4 socket.
      ipv6 = false
      fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
      guard fd >= 0 else {
        throw Exception(name: "UdpBindFailed", description: "No UDP socket (errno \(errno))")
      }
      var address = sockaddr_in()
      address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
      address.sin_family = sa_family_t(AF_INET)
      address.sin_addr.s_addr = INADDR_ANY
      if bindAny(fd, &address) != 0 {
        let error = errno
        Darwin.close(fd)
        throw Exception(name: "UdpBindFailed", description: "UDP bind failed (errno \(error))")
      }
    }
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
    return (fd, ipv6)
  }

  private static func bindAny<Address>(_ fd: Int32, _ address: inout Address) -> Int32 {
    withUnsafePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        Darwin.bind(fd, $0, socklen_t(MemoryLayout<Address>.size))
      }
    }
  }

  // MARK: addresses

  /** IPv4 of Wi-Fi/Ethernet (en*) and global IPv6 of Wi-Fi/Ethernet and mobile data (pdp_ip*). */
  private static func interfaceAddresses() -> ([String], [String]) {
    var ipv4: [String] = []
    var ipv6: [String] = []
    var first: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&first) == 0 else {
      return ([], [])
    }
    defer { freeifaddrs(first) }
    var current = first
    while let entry = current {
      defer { current = entry.pointee.ifa_next }
      let flags = Int32(bitPattern: entry.pointee.ifa_flags)
      guard let address = entry.pointee.ifa_addr,
            (flags & IFF_UP) != 0, (flags & IFF_RUNNING) != 0, (flags & IFF_LOOPBACK) == 0 else {
        continue
      }
      let name = String(cString: entry.pointee.ifa_name)
      // en0 is Wi-Fi, further en* are Ethernet adapters; pdp_ip* is mobile data. Not: utun/ipsec/ppp
      // (VPNs), bridge* (the phone's hotspot), awdl/llw (AirDrop), anpi/ap (internal).
      let local = name.hasPrefix("en")
      let mobile = name.hasPrefix("pdp_ip")
      guard local || mobile else {
        continue
      }
      switch Int32(address.pointee.sa_family) {
      case AF_INET where local:
        let text = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer -> String? in
          var value = pointer.pointee.sin_addr
          // 169.254/16 is link-local: no device answers there.
          if (UInt32(bigEndian: value.s_addr) >> 16) == 0xA9FE {
            return nil
          }
          return ntop(AF_INET, &value, Int(INET_ADDRSTRLEN))
        }
        if let text {
          ipv4.append(text)
        }
      case AF_INET6:
        let text = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer -> String? in
          var value = pointer.pointee.sin6_addr
          return isGlobal(value) ? ntop(AF_INET6, &value, Int(INET6_ADDRSTRLEN)) : nil
        }
        if let text {
          ipv6.append(text)
        }
      default:
        break
      }
    }
    return (ipv4, ipv6)
  }

  /**
   The address this phone sends from to the IPv6 internet, as its routing and address selection decide
   (usually a temporary address of the active network). A UDP socket is given a destination and asked for
   its own address: nothing is sent. Nil without IPv6 or without a route.
   */
  private static func outgoingIpv6() -> String? {
    let fd = Darwin.socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
    guard fd >= 0 else {
      return nil
    }
    defer { Darwin.close(fd) }
    // Any global address has the same route; this one is reserved for documentation (RFC 3849).
    var destination = sockaddr_in6()
    destination.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
    destination.sin6_family = sa_family_t(AF_INET6)
    destination.sin6_port = UInt16(9).bigEndian
    guard inet_pton(AF_INET6, "2001:db8::1", &destination.sin6_addr) == 1 else {
      return nil
    }
    let connected = withUnsafePointer(to: &destination) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
      }
    }
    guard connected == 0 else {
      return nil
    }
    var local = sockaddr_in6()
    var length = socklen_t(MemoryLayout<sockaddr_in6>.size)
    let named = withUnsafeMutablePointer(to: &local) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
    }
    guard named == 0, isGlobal(local.sin6_addr) else {
      return nil
    }
    var value = local.sin6_addr
    return ntop(AF_INET6, &value, Int(INET6_ADDRSTRLEN))
  }

  /** A global unicast IPv6 address (2000::/3). */
  fileprivate static func isGlobal(_ address: in6_addr) -> Bool {
    (address.__u6_addr.__u6_addr8.0 & 0xE0) == 0x20
  }

  fileprivate static func ntop(_ family: Int32, _ address: UnsafeRawPointer, _ size: Int) -> String? {
    var buffer = [CChar](repeating: 0, count: size)
    guard inet_ntop(family, address, &buffer, socklen_t(size)) != nil else {
      return nil
    }
    return String(cString: buffer)
  }

  private static func distinct(_ values: [String]) -> [String] {
    var seen = Set<String>()
    return values.filter { seen.insert($0).inserted }
  }
}

private extension NSLock {
  /** NSLocking.withLock needs iOS 16; the app supports older versions. */
  func locked<Value>(_ body: () throws -> Value) rethrows -> Value {
    lock()
    defer { unlock() }
    return try body()
  }
}

/** One socket and the dispatch source that receives on it. Received datagrams go to JavaScript as events. */
private final class UdpSocket {
  let id: Int
  private let fd: Int32
  private let ipv6: Bool
  private let source: DispatchSourceRead
  private let onMessage: (String, Int, Data) -> Void
  private let onFailure: () -> Void
  private let closed = NSLock()
  private var isClosed = false

  init(id: Int, fd: Int32, ipv6: Bool, queue: DispatchQueue,
       onMessage: @escaping (String, Int, Data) -> Void, onFailure: @escaping () -> Void) {
    self.id = id
    self.fd = fd
    self.ipv6 = ipv6
    self.onMessage = onMessage
    self.onFailure = onFailure
    source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
    source.setEventHandler { [weak self] in self?.receive() }
    // The descriptor is closed only once the source no longer uses it.
    source.setCancelHandler { Darwin.close(fd) }
  }

  func start() {
    source.resume()
  }

  func localPort() throws -> Int {
    var storage = sockaddr_storage()
    var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
    let named = withUnsafeMutablePointer(to: &storage) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
    }
    guard named == 0 else {
      throw Exception(name: "UdpBindFailed", description: "No local port (errno \(errno))")
    }
    let family = Int32(storage.ss_family)
    return withUnsafePointer(to: &storage) { pointer in
      if family == AF_INET6 {
        return pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { Int(UInt16(bigEndian: $0.pointee.sin6_port)) }
      }
      return pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { Int(UInt16(bigEndian: $0.pointee.sin_port)) }
    }
  }

  func send(_ data: Data, host: String, port: Int) {
    guard port > 0, port <= 65_535 else {
      return
    }
    var v4 = in_addr()
    var v6 = in6_addr()
    let isV4 = inet_pton(AF_INET, host, &v4) == 1
    if !isV4 && inet_pton(AF_INET6, host, &v6) != 1 {
      return
    }
    data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
      guard let base = bytes.baseAddress else {
        return
      }
      if ipv6 {
        var address = sockaddr_in6()
        address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        address.sin6_family = sa_family_t(AF_INET6)
        address.sin6_port = UInt16(port).bigEndian
        if isV4 {
          // ::ffff:a.b.c.d, how a dual-stack socket reaches an IPv4 peer.
          var mapped = in6_addr()
          withUnsafeMutableBytes(of: &mapped) { target in
            target[10] = 0xFF
            target[11] = 0xFF
            withUnsafeBytes(of: v4) { source in
              for index in 0..<4 { target[12 + index] = source[index] }
            }
          }
          address.sin6_addr = mapped
        } else {
          address.sin6_addr = v6
        }
        _ = withUnsafePointer(to: &address) {
          $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            sendto(fd, base, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
          }
        }
      } else if isV4 {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(port).bigEndian
        address.sin_addr = v4
        _ = withUnsafePointer(to: &address) {
          $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            sendto(fd, base, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
          }
        }
      }
    }
  }

  /** Reads every datagram that is waiting; called on the module's queue. */
  private func receive() {
    var buffer = [UInt8](repeating: 0, count: 65_536)
    while true {
      var storage = sockaddr_storage()
      var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
      let count = buffer.withUnsafeMutableBytes { bytes in
        withUnsafeMutablePointer(to: &storage) {
          $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            recvfrom(fd, bytes.baseAddress, bytes.count, 0, $0, &length)
          }
        }
      }
      if count < 0 {
        let error = errno
        if error == EAGAIN || error == EWOULDBLOCK || error == EINTR {
          return
        }
        // The socket is broken (for example after the app was suspended): the SDK sees the session
        // fail and starts a new one, as on Android.
        onFailure()
        return
      }
      guard let host = Self.host(of: &storage) else {
        continue
      }
      onMessage(host.0, host.1, Data(buffer[0..<count]))
    }
  }

  /** The sender's address and port. An IPv4 peer on the dual-stack socket comes as IPv4, as on Android. */
  private static func host(of storage: inout sockaddr_storage) -> (String, Int)? {
    switch Int32(storage.ss_family) {
    case AF_INET6:
      return withUnsafePointer(to: &storage) {
        $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer -> (String, Int)? in
          var address = pointer.pointee.sin6_addr
          let port = Int(UInt16(bigEndian: pointer.pointee.sin6_port))
          let bytes = withUnsafeBytes(of: &address) { Array($0) }
          if bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xFF && bytes[11] == 0xFF {
            return ("\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])", port)
          }
          guard let text = ConnectivitizerNativeModule.ntop(AF_INET6, &address, Int(INET6_ADDRSTRLEN)) else {
            return nil
          }
          return (text, port)
        }
      }
    case AF_INET:
      return withUnsafePointer(to: &storage) {
        $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer -> (String, Int)? in
          var address = pointer.pointee.sin_addr
          guard let text = ConnectivitizerNativeModule.ntop(AF_INET, &address, Int(INET_ADDRSTRLEN)) else {
            return nil
          }
          return (text, Int(UInt16(bigEndian: pointer.pointee.sin_port)))
        }
      }
    default:
      return nil
    }
  }

  func close() {
    closed.lock()
    defer { closed.unlock() }
    if isClosed {
      return
    }
    isClosed = true
    source.cancel()
  }
}
