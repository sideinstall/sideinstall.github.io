// Sideinstall Web: mDNS relay for pairing (Swift version).
//
// Run it on an Apple device on the iPhone's own Wi-Fi network (the same L2
// network): a Mac, or an iPad. Then enter the device's IP address on the page.
//
//   Mac:  curl -fsSLO https://sideinstall.github.io/pair-helper.swift && swift pair-helper.swift
//   iPad: paste this whole file into a new playground in Swift Playgrounds and
//         run it (allow Local Network access when asked).
//
// It does only what Safari can't: it announces the pairable host over
// Bonjour (so Settings › Privacy & Security › Developer Mode lists "Pair with
// Sideinstall Web") and passes the iPhone's connection to and from the page.
// Pairing itself (keys, the code you type, SRP) runs in the page; this never
// sees the code or the keys.
//
// Link with the page, on the page's connection to port 50891:
//   page → helper  "SIWH" | 1 | interface IPv4 (4) | u16 len | announcement | u16 len | goodbye
//   helper → page  "SIWA" | u8 len | version       announcing
//                  "SIWD" | u8 len | iPhone's IP   then raw bytes both ways
//                  "SIWE" | u8 len | message       failed
// This version announces through the system's Bonjour (Network.framework):
// it takes the instance name and TXT records from the page's mDNS packet;
// the system supplies the address, and the iPhone's port is whatever port
// the system gave the listener (the packet's 50890 is for the shell version).

import Foundation
import Network
#if canImport(PlaygroundSupport)
import PlaygroundSupport
PlaygroundPage.current.needsIndefiniteExecution = true
#endif

let pagePort: UInt16 = 50891
let serviceType = "_remotepairing-pairable-host._tcp"
let queue = DispatchQueue(label: "sideinstall.pair-helper")

func say(_ text: String) {
    print(text)
    fflush(stdout)
}

// MARK: - The page's mDNS packet

struct Announcement {
    var instance = ""
    var txt: [String: String] = [:]
}

/// Reads PTR/SRV/TXT from the response the page built (no name compression).
func parseAnnouncement(_ p: [UInt8]) -> Announcement? {
    guard p.count >= 12 else { return nil }
    let answers = Int(p[6]) << 8 | Int(p[7])
    var pos = 12
    func name() -> String? {
        var labels: [String] = []
        while pos < p.count {
            let len = Int(p[pos])
            pos += 1
            if len == 0 { return labels.joined(separator: ".") }
            guard len < 64, pos + len <= p.count else { return nil }
            labels.append(String(decoding: p[pos..<pos + len], as: UTF8.self))
            pos += len
        }
        return nil
    }
    var out = Announcement()
    for _ in 0..<answers {
        guard let owner = name(), pos + 10 <= p.count else { return nil }
        let type = Int(p[pos]) << 8 | Int(p[pos + 1])
        let length = Int(p[pos + 8]) << 8 | Int(p[pos + 9])
        pos += 10
        guard pos + length <= p.count else { return nil }
        let rdata = Array(p[pos..<pos + length])
        pos += length
        switch type {
        case 33: // SRV: the owner is "<instance>.<service>.local"
            out.instance = String(owner.prefix { $0 != "." })
        case 16: // TXT
            var i = 0
            while i < rdata.count {
                let len = Int(rdata[i])
                i += 1
                guard i + len <= rdata.count else { break }
                let entry = String(decoding: rdata[i..<i + len], as: UTF8.self)
                i += len
                if let eq = entry.firstIndex(of: "=") {
                    out.txt[String(entry[..<eq])] = String(entry[entry.index(after: eq)...])
                }
            }
        default:
            break
        }
    }
    return out.instance.isEmpty ? nil : out
}

// MARK: - One pairing session

func frame(_ tag: String, _ text: String) -> Data {
    let body = Array(text.utf8.prefix(255))
    return Data(tag.utf8) + Data([UInt8(body.count)]) + Data(body)
}

final class Session {
    let page: NWConnection
    var buffer: [UInt8] = []
    var deviceListener: NWListener?
    var device: NWConnection?
    var closed = false
    let onEnd: () -> Void

    init(page: NWConnection, onEnd: @escaping () -> Void) {
        self.page = page
        self.onEnd = onEnd
    }

    func start() {
        page.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.end()
            default: break
            }
        }
        page.start(queue: queue)
        readHello()
    }

    func end() {
        guard !closed else { return }
        closed = true
        deviceListener?.cancel() // withdraws the Bonjour announcement
        device?.cancel()
        page.cancel()
        say("Pairing connection closed. Waiting for the page again.")
        onEnd()
    }

    func fail(_ message: String) {
        page.send(content: frame("SIWE", message), completion: .contentProcessed { [weak self] _ in self?.end() })
    }

    /// Waits until `count` bytes are buffered.
    func need(_ count: Int, then: @escaping () -> Void) {
        if buffer.count >= count { return then() }
        page.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, complete, error in
            guard let self else { return }
            if let data { self.buffer += data }
            if self.buffer.count >= count { return then() }
            if complete || error != nil { return self.end() }
            self.need(count, then: then)
        }
    }

    func readHello() {
        need(9) { [self] in
            guard Array(buffer[0..<4]) == Array("SIWH".utf8) else {
                say("Something that isn't the page connected; ignored.")
                return end()
            }
            guard buffer[4] == 1 else { return fail("this helper speaks link version 1; get the latest helper") }
            need(11) { [self] in
                let announceLength = Int(buffer[9]) << 8 | Int(buffer[10])
                need(11 + announceLength + 2) { [self] in
                    let announce = Array(buffer[11..<11 + announceLength])
                    guard let advert = parseAnnouncement(announce) else { return fail("the page sent an announcement this helper can't read") }
                    buffer.removeAll()
                    advertise(advert)
                }
            }
        }
    }

    func advertise(_ advert: Announcement) {
        do {
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            let listener = try NWListener(using: params, on: .any)
            listener.service = NWListener.Service(name: advert.instance, type: serviceType, domain: "local.", txtRecord: NWTXTRecord(advert.txt))
            listener.stateUpdateHandler = { [weak self] state in
                if case .failed(let error) = state { self?.fail("can't announce: \(error)") }
            }
            listener.newConnectionHandler = { [weak self] conn in self?.deviceConnected(conn) }
            listener.start(queue: queue)
            deviceListener = listener
            page.send(content: frame("SIWA", "1"), completion: .idempotent)
            say("Announcing \"\(advert.txt["name"] ?? "Sideinstall Web")\". On the iPhone: Settings › Privacy & Security › Developer Mode › Pair with …")
        } catch {
            fail("can't listen for the iPhone: \(error)")
        }
    }

    func deviceConnected(_ conn: NWConnection) {
        guard device == nil else { return conn.cancel() }
        device = conn
        var ip = ""
        if case .hostPort(let host, _) = conn.endpoint {
            ip = "\(host)".split(separator: "%").first.map(String.init) ?? ""
        }
        say("The iPhone connected from \(ip). Type the code the page shows.")
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.end()
            default: break
            }
        }
        conn.start(queue: queue)
        page.send(content: frame("SIWD", ip), completion: .idempotent)
        pipe(from: page, to: conn)
        pipe(from: conn, to: page)
    }

    func pipe(from: NWConnection, to: NWConnection) {
        from.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, complete, error in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty {
                to.send(content: data, completion: .contentProcessed { [weak self] sendError in
                    guard let self else { return }
                    if sendError != nil { return self.end() }
                    if complete || error != nil { return self.end() }
                    self.pipe(from: from, to: to)
                })
            } else if complete || error != nil {
                self.end()
            } else {
                self.pipe(from: from, to: to)
            }
        }
    }
}

// MARK: - Main

/// This device's addresses as the page should type them: IPv4 ones
/// ("192.168.1.10:50891") and global IPv6 ones ("[2001:db8::10]:50891", for
/// a page that reaches the helper over IPv6).
func localAddresses() -> (v4: [String], v6: [String]) {
    var v4: [String] = []
    var v6: [String] = []
    var list: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&list) == 0 else { return (v4, v6) }
    defer { freeifaddrs(list) }
    var cursor = list
    while let entry = cursor?.pointee {
        defer { cursor = entry.ifa_next }
        guard let addr = entry.ifa_addr else { continue }
        let family = Int32(addr.pointee.sa_family)
        guard family == AF_INET || family == AF_INET6 else { continue }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
        let text = String(cString: host)
        if family == AF_INET {
            if !text.hasPrefix("127.") && !text.hasPrefix("169.254.") { v4.append("\(text):\(pagePort)") }
        } else {
            let lower = text.lowercased()
            // Global addresses only: not loopback, link-local (fe80::/10) or scoped.
            if lower != "::1" && !lower.hasPrefix("fe8") && !lower.hasPrefix("fe9") && !lower.hasPrefix("fea") && !lower.hasPrefix("feb") && !lower.contains("%") {
                let entry = "[\(text)]:\(pagePort)"
                if !v6.contains(entry) { v6.append(entry) }
            }
        }
    }
    return (v4, v6)
}

var current: Session?
var pages: NWListener?

/// Listens for the page. A port another run just let go of can sit in
/// TIME_WAIT for half a minute: keep trying for a minute before giving up.
func listenForPage(attempt: Int = 1) {
    let params = NWParameters.tcp
    params.allowLocalEndpointReuse = true
    guard let listener = try? NWListener(using: params, on: NWEndpoint.Port(rawValue: pagePort)!) else {
        say("Can't listen on port \(pagePort).")
        exit(1)
    }
    listener.newConnectionHandler = { conn in
        if current != nil {
            conn.cancel() // one pairing at a time
            return
        }
        say("Page connected.")
        let session = Session(page: conn) { current = nil }
        current = session
        session.start()
    }
    listener.stateUpdateHandler = { state in
        switch state {
        case .ready:
            say("Sideinstall Web mDNS relay (Swift, link version 1)")
            let addresses = localAddresses()
            say(addresses.v4.isEmpty ? "Enter this device's Wi-Fi IPv4 address in the page (port \(pagePort))."
                                     : "Enter this device's address in the page: \(addresses.v4.joined(separator: " or "))")
            // macOS lists temporary IPv6 addresses too; a few are enough.
            if !addresses.v6.isEmpty {
                say("  or over IPv6: \(addresses.v6.prefix(3).joined(separator: " or "))")
            }
            say("Waiting for the page… (Ctrl+C or Stop to quit)")
        case .failed(let error):
            listener.cancel()
            if attempt < 30 {
                if attempt == 1 { say("Port \(pagePort) is busy (\(error)); trying again for a minute…") }
                queue.asyncAfter(deadline: .now() + 2) { listenForPage(attempt: attempt + 1) }
            } else {
                say("Can't listen on port \(pagePort): \(error). Is the helper already running?")
                exit(1)
            }
        default:
            break
        }
    }
    listener.start(queue: queue)
    pages = listener
}

listenForPage()

#if !canImport(PlaygroundSupport)
dispatchMain()
#endif
