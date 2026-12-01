// Sideinstall Web: mDNS relay for pairing (Swift version).
//
// Run it on an Apple device on the iPhone's own Wi-Fi network (the same L2
// network): a Mac, or an iPad. Then scan the QR code it shows with the
// iPhone's camera: the page opens and connects to it straight over the LAN.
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
// the system gave the listener.
//
// The page connects over TCP (an address typed in, through Tailscale or a
// Wisp relay) or over WebRTC (UDP 50891, opened from the QR code). For WebRTC
// this is an ICE-lite peer, as the Rust helper (src/rtc in
// https://github.com/sideinstall/PairingHelper): its offer is in the QR code
// ("rtc=<ufrag>.<password>.<base64url SHA-256 of the certificate>"), the page
// answers and checks in, and the answer never has to come back. DTLS 1.2 with
// this as the server (ECDHE-ECDSA-AES128-GCM-SHA256), then SCTP with one
// pre-negotiated channel (id 0) carrying the same link as TCP. Each channel
// is handed to the TCP side as a loopback connection.

import CoreImage
import CryptoKit
import Foundation
import Network
#if canImport(PlaygroundSupport)
import PlaygroundSupport
import SwiftUI
PlaygroundPage.current.needsIndefiniteExecution = true
#endif

let pagePort: UInt16 = 50891
let serviceType = "_remotepairing-pairable-host._tcp"
let queue = DispatchQueue(label: "sideinstall.pair-helper")
/// The page the QR code opens: "--site URL", else $SIW_SITE, else the site
/// this copy came from (a site publishing Sideinstall Web writes itself here).
let site: String = {
    let args = CommandLine.arguments
    if let i = args.firstIndex(of: "--site"), i + 1 < args.count { return args[i + 1] }
    if let s = ProcessInfo.processInfo.environment["SIW_SITE"], s.hasPrefix("https://") || s.hasPrefix("http://") { return s }
    return "https://sideinstall.github.io/" // published-site
}()

func say(_ text: String) {
    print(text)
    fflush(stdout)
}

// MARK: - Bytes

typealias Bytes = [UInt8]

extension Array where Element == UInt8 {
    func u16(_ i: Int) -> Int { Int(self[i]) << 8 | Int(self[i + 1]) }
    func u24(_ i: Int) -> Int { Int(self[i]) << 16 | Int(self[i + 1]) << 8 | Int(self[i + 2]) }
    func u32(_ i: Int) -> UInt32 {
        UInt32(self[i]) << 24 | UInt32(self[i + 1]) << 16 | UInt32(self[i + 2]) << 8 | UInt32(self[i + 3])
    }
    mutating func put16(_ v: Int) { append(contentsOf: [UInt8(v >> 8 & 0xff), UInt8(v & 0xff)]) }
    mutating func put24(_ v: Int) { append(contentsOf: [UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)]) }
    mutating func put32(_ v: UInt32) {
        append(contentsOf: [UInt8(v >> 24 & 0xff), UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)])
    }
    mutating func pad4() { while count % 4 != 0 { append(0) } }
}

func randomBytes(_ n: Int) -> Bytes {
    var g = SystemRandomNumberGenerator()
    return (0..<n).map { _ in UInt8.random(in: 0...255, using: &g) }
}

func randomU32() -> UInt32 { randomBytes(4).u32(0) }

/// Letters and digits (ICE's ufrag and password).
func randomToken(_ n: Int) -> String {
    let chars = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
    var g = SystemRandomNumberGenerator()
    return String((0..<n).map { _ in chars[Int.random(in: 0..<chars.count, using: &g)] })
}

func base64url(_ b: Bytes) -> String {
    Data(b).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func crcTable(_ poly: UInt32) -> [UInt32] {
    (0..<256).map { i -> UInt32 in
        var c = UInt32(i)
        for _ in 0..<8 { c = c & 1 != 0 ? poly ^ (c >> 1) : c >> 1 }
        return c
    }
}

let crc32Table = crcTable(0xEDB8_8320) // STUN's FINGERPRINT
let crc32cTable = crcTable(0x82F6_3B78) // SCTP's checksum

func crc(_ table: [UInt32], _ data: Bytes) -> UInt32 {
    var c: UInt32 = ~0
    for b in data { c = table[Int((c ^ UInt32(b)) & 0xff)] ^ (c >> 8) }
    return ~c
}

/// Serial number arithmetic for 32-bit sequence numbers.
func after(_ a: UInt32, _ b: UInt32) -> Bool { a != b && a &- b < 1 << 31 }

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

// MARK: - WebRTC: the DTLS identity

func der(_ tag: UInt8, _ content: Bytes) -> Bytes {
    var out: Bytes = [tag]
    let n = content.count
    if n < 0x80 {
        out.append(UInt8(n))
    } else if n < 0x100 {
        out += [0x81, UInt8(n)]
    } else {
        out += [0x82, UInt8(n >> 8), UInt8(n & 0xff)]
    }
    return out + content
}

func derSeq(_ parts: [Bytes]) -> Bytes { der(0x30, parts.flatMap { $0 }) }

/// A fresh P-256 key and a self-signed certificate. Browsers check only that
/// its SHA-256 matches the fingerprint in the offer (from the QR code).
struct Identity {
    let key = P256.Signing.PrivateKey()
    let cert: Bytes
    let fingerprint: Bytes

    init() {
        let ecdsaWithSHA256: Bytes = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
        let ecPublicKey: Bytes = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]
        let prime256v1: Bytes = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
        let commonName: Bytes = [0x06, 0x03, 0x55, 0x04, 0x03]
        let algorithm = derSeq([ecdsaWithSHA256])
        let name = derSeq([der(0x31, derSeq([commonName, der(0x0c, Bytes("Sideinstall Web pairing helper".utf8))]))])
        var serial = randomBytes(8)
        serial[0] = serial[0] & 0x7f | 0x01
        let validity = derSeq([der(0x17, Bytes("250101000000Z".utf8)), der(0x17, Bytes("491231235959Z".utf8))])
        let publicKey = derSeq([derSeq([ecPublicKey, prime256v1]), der(0x03, [0] + Bytes(key.publicKey.x963Representation))])
        let tbs = derSeq([der(0xa0, der(0x02, [2])), der(0x02, serial), algorithm, name, validity, name, publicKey])
        let signature = Bytes(try! key.signature(for: Data(tbs)).derRepresentation)
        cert = derSeq([tbs, algorithm, der(0x03, [0] + signature)])
        fingerprint = Bytes(SHA256.hash(data: cert))
    }
}

// MARK: - WebRTC: ICE-lite (STUN)

let stunMagic: Bytes = [0x21, 0x12, 0xA4, 0x42]

/// RFC 7983: STUN starts with 0–3, DTLS with 20–63.
func isStun(_ p: Bytes) -> Bool { p.count >= 20 && p[0] < 4 && Array(p[4..<8]) == stunMagic }

struct StunCheck {
    let remoteUfrag: String
    let nominated: Bool
    let response: Bytes
}

func stunAttribute(_ m: inout Bytes, _ type: Int, _ value: Bytes) {
    m.put16(type)
    m.put16(value.count)
    m += value
    m.pad4()
}

func setStunLength(_ m: inout Bytes, extra: Int) {
    let len = m.count - 20 + extra
    m[2] = UInt8(len >> 8)
    m[3] = UInt8(len & 0xff)
}

/// Checks a binding request against our credentials and builds the answer.
func stunAnswer(_ p: Bytes, ufrag: String, pwd: String, from: NWEndpoint) -> StunCheck? {
    guard isStun(p), p.u16(0) == 0x0001 else { return nil }
    let len = p.u16(2)
    guard len % 4 == 0, 20 + len <= p.count else { return nil }
    let msg = Array(p[0..<20 + len])
    var username: String?, integrity: (Int, Bytes)?, nominated = false
    var pos = 20
    while pos + 4 <= msg.count {
        let type = msg.u16(pos), alen = msg.u16(pos + 2)
        guard pos + 4 + alen <= msg.count else { return nil }
        let value = Array(msg[pos + 4..<pos + 4 + alen])
        if type == 0x0006 { username = String(bytes: value, encoding: .utf8) }
        if type == 0x0025 { nominated = true }
        if type == 0x0008 { integrity = (pos, value); break } // MESSAGE-INTEGRITY: nothing after it counts
        pos += 4 + (alen + 3) / 4 * 4
    }
    guard let parts = username?.split(separator: ":", maxSplits: 1), parts.count == 2,
          parts[0] == ufrag, let (at, mac) = integrity, mac.count == 20 else { return nil }
    var signed = Array(msg[0..<at])
    setStunLength(&signed, extra: 24)
    let key = SymmetricKey(data: Bytes(pwd.utf8))
    guard HMAC<Insecure.SHA1>.isValidAuthenticationCode(mac, authenticating: signed, using: key) else { return nil }

    // A binding success with the address we saw.
    var m: Bytes = [0x01, 0x01, 0, 0] + stunMagic + Array(msg[8..<20])
    var xored: Bytes = [0]
    var ip = Bytes(), port = 0
    if case .hostPort(let host, let p) = from {
        port = Int(p.rawValue)
        switch host {
        case .ipv4(let a): ip = Bytes(a.rawValue)
        case .ipv6(let a): ip = Bytes(a.rawValue)
        default: return nil
        }
    }
    xored.append(ip.count == 4 ? 1 : 2)
    xored.put16(port ^ 0x2112)
    let mask = stunMagic + Array(msg[8..<20])
    xored += zip(ip, mask).map { $0 ^ $1 }
    stunAttribute(&m, 0x0020, xored)
    setStunLength(&m, extra: 24)
    stunAttribute(&m, 0x0008, Bytes(HMAC<Insecure.SHA1>.authenticationCode(for: m, using: key)))
    setStunLength(&m, extra: 8)
    var fingerprint = Bytes()
    fingerprint.put32(crc(crc32Table, m) ^ 0x5354_554e)
    stunAttribute(&m, 0x8028, fingerprint)
    return StunCheck(remoteUfrag: String(parts[1]), nominated: nominated, response: m)
}

// MARK: - WebRTC: DTLS 1.2 server

/// The TLS 1.2 PRF with SHA-256.
func prf(_ secret: Bytes, _ label: String, _ seed: Bytes, _ n: Int) -> Bytes {
    let key = SymmetricKey(data: secret)
    let labelSeed = Bytes(label.utf8) + seed
    func h(_ d: Bytes) -> Bytes { Bytes(HMAC<SHA256>.authenticationCode(for: d, using: key)) }
    var a = h(labelSeed), out = Bytes()
    while out.count < n {
        out += h(a + labelSeed)
        a = h(a)
    }
    return Array(out.prefix(n))
}

enum DtlsEvent {
    case send(Bytes), connected, data(Bytes), closed(String)
}

/// Just what a browser's WebRTC client needs: ECDHE-ECDSA-AES128-GCM-SHA256
/// on P-256, the extended master secret when offered, no client certificate.
final class Dtls {
    enum Stage { case hello, keyExchange, finished, connected, closed }
    let version: Bytes = [0xfe, 0xfd]
    let id: Identity
    var stage = Stage.hello
    var clientRandom = Bytes(repeating: 0, count: 32)
    let serverRandom = randomBytes(32)
    var transcript = Bytes()
    var secret: P256.KeyAgreement.PrivateKey?
    var extendedMasterSecret = false
    var master = Bytes()
    var clientKey: SymmetricKey?, serverKey: SymmetricKey?
    var clientIV = Bytes(), serverIV = Bytes()
    var seq: [UInt64] = [0, 0]
    var clientSeq = 0, serverSeq = 0
    var partial: (kind: UInt8, seq: Int, body: Bytes, have: [Bool])?
    var flight = Bytes()

    init(id: Identity) { self.id = id }

    var isConnected: Bool { stage == .connected }

    func handle(_ d: Bytes) -> [DtlsEvent] {
        var events: [DtlsEvent] = []
        var repeatFlight = false
        var pos = 0
        while pos + 13 <= d.count && stage != .closed {
            let kind = d[pos], epoch = d.u16(pos + 3), seq8 = Array(d[pos + 3..<pos + 11]), len = d.u16(pos + 11)
            guard pos + 13 + len <= d.count else { break }
            let body = Array(d[pos + 13..<pos + 13 + len])
            pos += 13 + len
            var plain: Bytes
            if epoch == 0 {
                plain = body
            } else if epoch == 1, let p = open(kind, seq8, body) {
                plain = p
            } else {
                continue // not ours, or damaged: drop it
            }
            switch kind {
            case 22: onHandshake(plain, &events, &repeatFlight)
            case 21:
                if plain.count >= 2 && (plain[0] == 2 || plain[1] == 0) {
                    stage = .closed
                    events.append(.closed("the browser ended DTLS (alert \(plain[1]))"))
                }
            case 23 where epoch == 1 && stage == .connected:
                events.append(.data(plain))
            default:
                break
            }
        }
        if repeatFlight && !flight.isEmpty && stage != .closed { events.append(.send(flight)) }
        return events
    }

    func fail(_ events: inout [DtlsEvent], _ alert: UInt8, _ why: String) {
        events.append(.send(serverKey != nil ? seal(21, [2, alert]) : plainRecord(21, [2, alert])))
        stage = .closed
        events.append(.closed(why))
    }

    func onHandshake(_ r: Bytes, _ events: inout [DtlsEvent], _ repeatFlight: inout Bool) {
        var pos = 0
        while pos + 12 <= r.count && stage != .closed {
            let kind = r[pos], total = r.u24(pos + 1), seq = r.u16(pos + 4), offset = r.u24(pos + 6), len = r.u24(pos + 9)
            guard pos + 12 + len <= r.count else { return }
            let fragment = Array(r[pos + 12..<pos + 12 + len])
            pos += 12 + len
            if seq < clientSeq {
                // The client didn't hear our answer to its last flight.
                if kind == 1 || kind == 20 { repeatFlight = true }
                continue
            }
            if seq > clientSeq || offset + len > total || total > 16 * 1024 { continue }
            var complete: Bytes?
            if offset == 0 && len == total {
                complete = fragment
            } else {
                if partial == nil { partial = (kind, seq, Bytes(repeating: 0, count: total), Array(repeating: false, count: total)) }
                guard var p = partial, p.kind == kind, p.seq == seq, p.body.count == total else { continue }
                p.body.replaceSubrange(offset..<offset + len, with: fragment)
                for i in offset..<offset + len { p.have[i] = true }
                partial = p
                if p.have.allSatisfy({ $0 }) {
                    complete = p.body
                    partial = nil
                }
            }
            if let body = complete {
                clientSeq += 1
                onMessage(kind, seq, body, &events)
            }
        }
    }

    func message(_ kind: UInt8, _ seq: Int, _ body: Bytes) -> Bytes {
        var m: Bytes = [kind]
        m.put24(body.count)
        m.put16(seq)
        m += [0, 0, 0]
        m.put24(body.count)
        return m + body
    }

    func onMessage(_ kind: UInt8, _ seq: Int, _ body: Bytes, _ events: inout [DtlsEvent]) {
        let msg = message(kind, seq, body)
        switch (stage, kind) {
        case (.hello, 1):
            guard let hello = parseClientHello(body) else {
                return fail(&events, 40, "the browser offered no cipher suite this helper has")
            }
            transcript += msg
            serverFlight(random: hello.random, ems: hello.ems, srtp: hello.srtp)
            events.append(.send(flight))
            stage = .keyExchange
        case (.keyExchange, 16):
            transcript += msg
            guard deriveKeys(body) else { return fail(&events, 47, "bad ClientKeyExchange") }
            stage = .finished
        case (.finished, 20):
            let expected = prf(master, "client finished", Bytes(SHA256.hash(data: transcript)), 12)
            guard body == expected else { return fail(&events, 51, "the browser's Finished didn't match") }
            transcript += msg
            let verify = prf(master, "server finished", Bytes(SHA256.hash(data: transcript)), 12)
            let finished = message(20, serverSeq, verify)
            serverSeq += 1
            flight = plainRecord(20, [1]) + seal(22, finished)
            events.append(.send(flight))
            stage = .connected
            events.append(.connected)
        default:
            fail(&events, 10, "unexpected DTLS handshake message")
        }
    }

    func parseClientHello(_ b: Bytes) -> (random: Bytes, ems: Bool, srtp: Bytes?)? {
        guard b.count >= 35 else { return nil }
        let random = Array(b[2..<34])
        var pos = 34
        func skip8() -> Bool { guard pos < b.count else { return false }; pos += 1 + Int(b[pos]); return pos <= b.count }
        guard skip8(), skip8(), pos + 2 <= b.count else { return nil } // session id, cookie
        let n = b.u16(pos)
        guard pos + 2 + n <= b.count else { return nil }
        let suites = Array(b[pos + 2..<pos + 2 + n])
        guard stride(from: 0, to: suites.count - 1, by: 2).contains(where: { suites[$0] == 0xc0 && suites[$0 + 1] == 0x2b }) else { return nil }
        pos += 2 + n
        guard skip8() else { return nil } // compression
        var ems = false, srtp: Bytes?
        if pos + 2 <= b.count {
            let end = min(b.count, pos + 2 + b.u16(pos))
            pos += 2
            while pos + 4 <= end {
                let type = b.u16(pos), len = b.u16(pos + 2)
                guard pos + 4 + len <= end else { break }
                if type == 0x0017 { ems = true }
                if type == 0x000e && len >= 4 { srtp = [b[pos + 6], b[pos + 7]] } // answering keeps every browser happy
                pos += 4 + len
            }
        }
        return (random, ems, srtp)
    }

    func serverFlight(random: Bytes, ems: Bool, srtp: Bytes?) {
        clientRandom = random
        extendedMasterSecret = ems
        var ext = Bytes()
        func add(_ type: Int, _ data: Bytes) { ext.put16(type); ext.put16(data.count); ext += data }
        add(0xff01, [0]) // renegotiation_info
        if ems { add(0x0017, []) }
        add(0x000b, [1, 0]) // uncompressed points
        if let p = srtp { add(0x000e, [0, 2, p[0], p[1], 0]) }
        var hello = version + serverRandom + [0, 0xc0, 0x2b, 0]
        hello.put16(ext.count)
        hello += ext

        var certificate = Bytes()
        certificate.put24(id.cert.count + 3)
        certificate.put24(id.cert.count)
        certificate += id.cert

        let ephemeral = P256.KeyAgreement.PrivateKey()
        secret = ephemeral
        let point = Bytes(ephemeral.publicKey.x963Representation)
        let params: Bytes = [3, 0, 23, UInt8(point.count)] + point
        let signature = Bytes(try! id.key.signature(for: Data(clientRandom + serverRandom + params)).derRepresentation)
        var keyExchange = params + [4, 3]
        keyExchange.put16(signature.count)
        keyExchange += signature

        flight = []
        for (kind, body) in [(UInt8(2), hello), (11, certificate), (12, keyExchange), (14, [])] {
            let m = message(kind, serverSeq, body)
            serverSeq += 1
            transcript += m
            flight += plainRecord(22, m)
        }
    }

    func deriveKeys(_ body: Bytes) -> Bool {
        guard let n = body.first, body.count >= 1 + Int(n), let secret,
              let theirs = try? P256.KeyAgreement.PublicKey(x963Representation: Data(body[1..<1 + Int(n)])),
              let shared = try? secret.sharedSecretFromKeyAgreement(with: theirs) else { return false }
        let premaster = shared.withUnsafeBytes { Bytes($0) }
        if extendedMasterSecret {
            master = prf(premaster, "extended master secret", Bytes(SHA256.hash(data: transcript)), 48)
        } else {
            master = prf(premaster, "master secret", clientRandom + serverRandom, 48)
        }
        let block = prf(master, "key expansion", serverRandom + clientRandom, 40)
        clientKey = SymmetricKey(data: block[0..<16])
        serverKey = SymmetricKey(data: block[16..<32])
        clientIV = Array(block[32..<36])
        serverIV = Array(block[36..<40])
        return true
    }

    func header(_ kind: UInt8, _ seq8: Bytes, _ len: Int) -> Bytes {
        var h = [kind] + version + seq8
        h.put16(len)
        return h
    }

    func nextSeq8(_ epoch: Int) -> Bytes {
        let n = seq[epoch]
        seq[epoch] += 1
        var s = Bytes()
        s.put16(epoch)
        for shift in stride(from: 40, through: 0, by: -8) { s.append(UInt8(n >> UInt64(shift) & 0xff)) }
        return s
    }

    func plainRecord(_ kind: UInt8, _ body: Bytes) -> Bytes {
        header(kind, nextSeq8(0), body.count) + body
    }

    /// Epoch 1: AES-128-GCM, the record's epoch and sequence number as the explicit nonce.
    func seal(_ kind: UInt8, _ plain: Bytes) -> Bytes {
        let seq8 = nextSeq8(1)
        var aad = seq8 + [kind] + version
        aad.put16(plain.count)
        let box = try! AES.GCM.seal(plain, using: serverKey!, nonce: try! AES.GCM.Nonce(data: serverIV + seq8), authenticating: aad)
        let payload = seq8 + Bytes(box.ciphertext) + Bytes(box.tag)
        return header(kind, seq8, payload.count) + payload
    }

    func open(_ kind: UInt8, _ seq8: Bytes, _ body: Bytes) -> Bytes? {
        guard let clientKey, body.count >= 24 else { return nil }
        let ciphertext = Array(body[8..<body.count - 16]), tag = Array(body[(body.count - 16)...])
        var aad = seq8 + [kind] + version
        aad.put16(ciphertext.count)
        guard let nonce = try? AES.GCM.Nonce(data: clientIV + Array(body[0..<8])),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag),
              let plain = try? AES.GCM.open(box, using: clientKey, authenticating: aad) else { return nil }
        return Bytes(plain)
    }

    func send(_ data: Bytes) -> Bytes? { stage == .connected ? seal(23, data) : nil }

    func closeNotify() -> Bytes? {
        defer { stage = .closed }
        return stage == .connected ? seal(21, [1, 0]) : nil
    }
}

// MARK: - WebRTC: SCTP, one reliable ordered channel

enum SctpEvent {
    case send(Bytes), open, message(Bytes), closed(String)
}

/// The server side of an association with the one pre-negotiated channel
/// (id 0): no DCEP, every message delivered in TSN order.
final class Sctp {
    enum State { case listen, established, closed }
    var state = State.listen
    var ports: Bytes = [0x13, 0x88, 0x13, 0x88]
    var myTag: UInt32 = 0, peerTag: UInt32 = 0
    var cookie = Bytes(), initAck = Bytes()
    var nextTSN: UInt32 = 0, ssn = 0
    var peerCum: UInt32 = 0
    var early: [UInt32: (flags: UInt8, ppid: UInt32, data: Bytes)] = [:]
    var messageBuffer = Bytes()
    var peerWindow: UInt32 = 0
    var unacked: [(tsn: UInt32, chunk: Bytes, sent: Date, tries: Int)] = []
    var queued: [(tsn: UInt32, chunk: Bytes)] = []
    let maxPayload = 1100, ourWindow: UInt32 = 1 << 20, rto = 1.0

    func chunk(_ type: UInt8, _ flags: UInt8, _ value: Bytes) -> Bytes {
        var c: Bytes = [type, flags]
        c.put16(4 + value.count)
        c += value
        c.pad4()
        return c
    }

    func packet(_ chunks: Bytes) -> Bytes {
        var p = ports
        p.put32(peerTag)
        p += [0, 0, 0, 0] + chunks
        let sum = crc(crc32cTable, p)
        // Least significant byte first (RFC 9260 appendix A).
        p[8] = UInt8(sum & 0xff); p[9] = UInt8(sum >> 8 & 0xff); p[10] = UInt8(sum >> 16 & 0xff); p[11] = UInt8(sum >> 24)
        return p
    }

    func handle(_ p: Bytes) -> [SctpEvent] {
        var events: [SctpEvent] = []
        guard p.count >= 16, state != .closed else { return events }
        var copy = p
        copy[8...11] = [0, 0, 0, 0]
        let sum = crc(crc32cTable, copy)
        guard p[8] == UInt8(sum & 0xff), p[9] == UInt8(sum >> 8 & 0xff), p[10] == UInt8(sum >> 16 & 0xff), p[11] == UInt8(sum >> 24) else { return events }
        let tag = p.u32(4)
        var replies = Bytes(), gotData = false
        var pos = 12
        while pos + 4 <= p.count {
            let type = p[pos], flags = p[pos + 1], len = p.u16(pos + 2)
            guard len >= 4, pos + len <= p.count else { break }
            let value = Array(p[pos + 4..<pos + len])
            pos += (len + 3) / 4 * 4
            if type == 1 { // INIT comes alone
                if tag == 0 { onInit(p, value, &events) }
                return events
            }
            guard tag == myTag, myTag != 0 else { return events }
            switch type {
            case 10 where value == cookie: // COOKIE ECHO
                replies += chunk(11, 0, [])
                if state == .listen {
                    state = .established
                    events.append(.open)
                }
            case 0 where state == .established && value.count > 12: // DATA
                gotData = true
                onData(flags, value.u32(0), value.u32(8), Array(value[12...]), &events)
            case 3 where value.count >= 12: // SACK
                let cum = value.u32(0)
                peerWindow = value.u32(4)
                unacked.removeAll { !after($0.tsn, cum) }
            case 4: // HEARTBEAT
                replies += chunk(5, 0, value)
            case 192 where value.count >= 4: // FORWARD TSN
                let cum = value.u32(0)
                if after(cum, peerCum) {
                    peerCum = cum
                    early = early.filter { after($0.key, cum) }
                    messageBuffer = []
                    deliver(&events)
                }
                gotData = true
            case 6: // ABORT
                state = .closed
                events.append(.closed("the browser aborted the association"))
                return events
            case 7: // SHUTDOWN
                events.append(.send(packet(chunk(8, 0, []))))
                state = .closed
                events.append(.closed("the page closed the connection"))
                return events
            case 14, 130: // SHUTDOWN COMPLETE; RE-CONFIG (a stream reset: the channel closed)
                state = .closed
                events.append(.closed("the page closed the channel"))
                return events
            default:
                break
            }
        }
        if gotData { replies += sack() }
        if !replies.isEmpty { events.append(.send(packet(replies))) }
        events += flush()
        return events
    }

    func onInit(_ p: Bytes, _ v: Bytes, _ events: inout [SctpEvent]) {
        guard v.count >= 16 else { return }
        let initiateTag = v.u32(0)
        guard initiateTag != 0 else { return }
        if state == .listen && initiateTag == peerTag && !initAck.isEmpty {
            events.append(.send(initAck)) // the browser didn't hear us: same answer
            return
        }
        guard state == .listen else { return }
        ports = [p[2], p[3], p[0], p[1]]
        peerTag = initiateTag
        peerWindow = v.u32(4)
        peerCum = v.u32(12) &- 1
        repeat { myTag = randomU32() } while myTag == 0
        nextTSN = randomU32()
        cookie = randomBytes(16)
        var value = Bytes()
        value.put32(myTag)
        value.put32(ourWindow)
        value.put16(0xffff) // outbound streams
        value.put16(0xffff) // inbound streams
        value.put32(nextTSN)
        value.put16(7) // state cookie
        value.put16(4 + cookie.count)
        value += cookie
        initAck = packet(chunk(2, 0, value))
        events.append(.send(initAck))
    }

    func onData(_ flags: UInt8, _ tsn: UInt32, _ ppid: UInt32, _ data: Bytes, _ events: inout [SctpEvent]) {
        guard after(tsn, peerCum), early.count < 4096 else { return }
        early[tsn] = (flags, ppid, data)
        deliver(&events)
    }

    func deliver(_ events: inout [SctpEvent]) {
        while let d = early.removeValue(forKey: peerCum &+ 1) {
            peerCum = peerCum &+ 1
            if d.flags & 2 != 0 { messageBuffer = [] } // B
            if d.ppid != 56 && d.ppid != 57 { messageBuffer += d.data } // 56/57: empty message
            if d.flags & 1 != 0 { // E
                events.append(.message(messageBuffer))
                messageBuffer = []
            }
        }
    }

    func sack() -> Bytes {
        var gaps: [(Int, Int)] = []
        for off in early.keys.map({ Int($0 &- peerCum) }).filter({ $0 <= 0xffff }).sorted() {
            if let last = gaps.last, last.1 + 1 == off { gaps[gaps.count - 1].1 = off } else { gaps.append((off, off)) }
        }
        var v = Bytes()
        v.put32(peerCum)
        v.put32(ourWindow)
        v.put16(gaps.count)
        v.put16(0)
        for (start, end) in gaps { v.put16(start); v.put16(end) }
        return chunk(3, 0, v)
    }

    func send(_ data: Bytes) -> [SctpEvent] {
        guard state == .established else { return [] }
        var i = 0
        while i < data.count {
            let piece = Array(data[i..<min(i + maxPayload, data.count)])
            i += maxPayload
            var v = Bytes()
            v.put32(nextTSN)
            v.put16(0) // stream 0
            v.put16(ssn)
            v.put32(53) // binary
            v += piece
            queued.append((nextTSN, chunk(0, 0b11, v))) // B and E
            nextTSN = nextTSN &+ 1
            ssn = (ssn + 1) & 0xffff
        }
        return flush()
    }

    func flush() -> [SctpEvent] {
        var events: [SctpEvent] = []
        while let q = queued.first {
            let inFlight = unacked.reduce(0) { $0 + $1.chunk.count }
            if !unacked.isEmpty && inFlight + q.chunk.count > Int(peerWindow) { break }
            events.append(.send(packet(q.chunk)))
            unacked.append((q.tsn, q.chunk, Date(), 1))
            queued.removeFirst()
        }
        return events
    }

    /// Resends what the browser hasn't acknowledged in time.
    func tick() -> [SctpEvent] {
        guard state == .established else { return [] }
        var events: [SctpEvent] = []
        let now = Date()
        for i in unacked.indices where now.timeIntervalSince(unacked[i].sent) >= rto * Double(1 << min(unacked[i].tries - 1, 3)) {
            unacked[i].sent = now
            unacked[i].tries += 1
            if unacked[i].tries > 10 {
                state = .closed
                return [.closed("the page stopped acknowledging")]
            }
            events.append(.send(packet(unacked[i].chunk)))
        }
        return events
    }

    func abort() -> Bytes? {
        defer { state = .closed }
        return state == .established ? packet(chunk(6, 0, [])) : nil
    }
}

// MARK: - WebRTC: the listener

final class RtcPeer {
    var conn: NWConnection // the browser's address we answer to
    let dtls: Dtls
    let sctp = Sctp()
    var bridge: NWConnection? // the loopback connection to the TCP side
    let born = Date()
    var seen = Date()

    init(conn: NWConnection, id: Identity) {
        self.conn = conn
        dtls = Dtls(id: id)
    }
}

final class RtcServer {
    let ufrag = randomToken(8)
    let pwd = randomToken(24)
    let id = Identity()
    var peers: [String: RtcPeer] = [:]
    var paths: [ObjectIdentifier: String] = [:]
    var listener: NWListener?
    var timer: DispatchSourceTimer?

    var offer: String { "\(ufrag).\(pwd).\(base64url(id.fingerprint))" }

    func start() -> Bool {
        let params = NWParameters.udp
        params.allowLocalEndpointReuse = true
        guard let l = try? NWListener(using: params, on: NWEndpoint.Port(rawValue: pagePort)!) else { return false }
        l.newConnectionHandler = { [weak self] conn in self?.accept(conn) }
        l.start(queue: queue)
        listener = l
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 0.2, repeating: 0.2)
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume()
        timer = t
        return true
    }

    /// Network.framework makes one connection per browser address.
    func accept(_ conn: NWConnection) {
        conn.start(queue: queue)
        receive(conn)
        // Addresses that never pass a check go away by themselves.
        queue.asyncAfter(deadline: .now() + 60) { [weak self] in
            if self?.paths[ObjectIdentifier(conn)] == nil { conn.cancel() }
        }
    }

    func receive(_ conn: NWConnection) {
        conn.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if let data, !data.isEmpty { self.datagram(conn, Bytes(data)) }
            if error == nil && conn.state != .cancelled { self.receive(conn) }
        }
    }

    func datagram(_ conn: NWConnection, _ d: Bytes) {
        if isStun(d) {
            guard let check = stunAnswer(d, ufrag: ufrag, pwd: pwd, from: conn.endpoint) else { return }
            conn.send(content: Data(check.response), completion: .idempotent)
            if peers[check.remoteUfrag] == nil {
                if peers.count >= 8, let oldest = peers.min(by: { $0.value.seen < $1.value.seen })?.key { drop(oldest) }
                peers[check.remoteUfrag] = RtcPeer(conn: conn, id: id)
            }
            let peer = peers[check.remoteUfrag]!
            peer.seen = Date()
            if check.nominated { peer.conn = conn }
            paths[ObjectIdentifier(conn)] = check.remoteUfrag
            return
        }
        guard (20...63).contains(d[0]), let u = paths[ObjectIdentifier(conn)], let peer = peers[u] else { return }
        peer.seen = Date()
        peer.conn = conn
        for e in peer.dtls.handle(d) {
            switch e {
            case .send(let r): conn.send(content: Data(r), completion: .idempotent)
            case .connected: break
            case .data(let packet): if !onSctp(u, peer.sctp.handle(packet)) { return }
            case .closed: return drop(u)
            }
        }
    }

    /// Returns false when the peer is gone.
    @discardableResult
    func onSctp(_ u: String, _ events: [SctpEvent]) -> Bool {
        for e in events {
            guard let peer = peers[u] else { return false }
            switch e {
            case .send(let p):
                if let r = peer.dtls.send(p) { peer.conn.send(content: Data(r), completion: .idempotent) }
            case .open:
                // The rest is the TCP link: hand it over through loopback.
                let bridge = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: pagePort)!, using: .tcp)
                peer.bridge = bridge
                bridge.stateUpdateHandler = { [weak self] state in
                    switch state {
                    case .failed, .cancelled: self?.drop(u)
                    default: break
                    }
                }
                bridge.start(queue: queue)
                pump(u, bridge)
            case .message(let m):
                peer.bridge?.send(content: Data(m), completion: .idempotent)
            case .closed:
                drop(u)
                return false
            }
        }
        return true
    }

    func pump(_ u: String, _ bridge: NWConnection) {
        bridge.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { [weak self] data, _, complete, error in
            guard let self, let peer = self.peers[u], peer.bridge === bridge else { return }
            if let data, !data.isEmpty, !self.onSctp(u, peer.sctp.send(Bytes(data))) { return }
            if complete || error != nil { return self.drop(u) }
            self.pump(u, bridge)
        }
    }

    func tick() {
        let now = Date()
        for (u, peer) in peers {
            if now.timeIntervalSince(peer.seen) > 60 || (peer.bridge == nil && now.timeIntervalSince(peer.born) > 30) {
                drop(u)
            } else {
                onSctp(u, peer.sctp.tick())
            }
        }
    }

    func drop(_ u: String) {
        guard let peer = peers.removeValue(forKey: u) else { return }
        if let a = peer.sctp.abort(), let r = peer.dtls.send(a) { peer.conn.send(content: Data(r), completion: .idempotent) }
        if let r = peer.dtls.closeNotify() { peer.conn.send(content: Data(r), completion: .idempotent) }
        peer.bridge?.cancel()
        for (k, v) in paths where v == u { paths.removeValue(forKey: k) }
    }
}

// MARK: - QR code

/// The QR code's modules (true = dark), from Core Image.
func qrModules(_ text: String) -> [[Bool]]? {
    guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
    filter.setValue(Data(text.utf8), forKey: "inputMessage")
    filter.setValue("L", forKey: "inputCorrectionLevel")
    guard let image = filter.outputImage else { return nil }
    let w = Int(image.extent.width), h = Int(image.extent.height)
    var pixels = Bytes(repeating: 0, count: w * h * 4)
    CIContext().render(image, toBitmap: &pixels, rowBytes: w * 4, bounds: image.extent, format: .RGBA8, colorSpace: CGColorSpaceCreateDeviceRGB())
    var rows = (0..<h).map { y in (0..<w).map { x in pixels[(y * w + x) * 4] < 128 } }
    // Core Image adds its own margin: keep just the symbol.
    let dark = rows.indices.filter { rows[$0].contains(true) }
    let cols = (0..<w).filter { x in rows.contains { $0[x] } }
    guard let top = dark.first, let bottom = dark.last, let left = cols.first, let right = cols.last else { return nil }
    rows = rows[top...bottom].map { Array($0[left...right]) }
    // The top-right corner holds a finder pattern; if it doesn't, the bitmap came out upside down.
    let n = rows.count
    let finder = (0..<7).allSatisfy { i in (0..<7).allSatisfy { j in
        rows[i][n - 7 + j] == (i == 0 || i == 6 || j == 0 || j == 6 || (2...4).contains(i) && (2...4).contains(j))
    } }
    return finder ? rows : rows.reversed()
}

/// Half blocks, two rows of modules per line, dark on white.
func qrText(_ m: [[Bool]], color: Bool) -> String {
    let quiet = 2, n = m.count
    func at(_ x: Int, _ y: Int) -> Bool { x >= 0 && y >= 0 && x < n && y < n && m[y][x] }
    var out = ""
    for y in stride(from: -quiet, to: n + quiet, by: 2) {
        if color { out += "\u{1b}[30;107m" }
        for x in -quiet..<n + quiet {
            switch (at(x, y), at(x, y + 1)) {
            case (true, true): out += "█"
            case (true, false): out += "▀"
            case (false, true): out += "▄"
            default: out += " "
            }
        }
        if color { out += "\u{1b}[0m" }
        out += "\n"
    }
    return out
}

#if canImport(PlaygroundSupport)
struct QRView: View {
    let modules: [[Bool]]
    let link: String
    var body: some View {
        VStack(spacing: 16) {
            Text("Scan with the iPhone's camera").font(.headline)
            Canvas { ctx, size in
                let n = modules.count + 4, cell = min(size.width, size.height) / CGFloat(n)
                ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(.white))
                for (y, row) in modules.enumerated() {
                    for (x, dark) in row.enumerated() where dark {
                        ctx.fill(Path(CGRect(x: CGFloat(x + 2) * cell, y: CGFloat(y + 2) * cell, width: cell, height: cell)), with: .color(.black))
                    }
                }
            }
            .frame(width: 320, height: 320)
            Text(link).font(.caption2).textSelection(.enabled)
        }
        .padding()
    }
}
#endif

// MARK: - Main

/// This device's LAN addresses: IPv4, and global IPv6 (up to two), on
/// interfaces that are up and do multicast (not tunnels, not loopback).
func localAddresses() -> (v4: [String], v6: [String]) {
    var v4: [String] = []
    var v6: [String] = []
    var list: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&list) == 0 else { return (v4, v6) }
    defer { freeifaddrs(list) }
    let virtual = ["lo", "utun", "awdl", "llw", "anpi", "bridge", "gif", "stf", "ipsec", "ppp", "tailscale"]
    var cursor = list
    while let entry = cursor?.pointee {
        defer { cursor = entry.ifa_next }
        guard let addr = entry.ifa_addr else { continue }
        let name = String(cString: entry.ifa_name)
        let flags = Int32(entry.ifa_flags)
        guard flags & IFF_UP != 0, flags & IFF_MULTICAST != 0, !virtual.contains(where: name.hasPrefix) else { continue }
        let family = Int32(addr.pointee.sa_family)
        guard family == AF_INET || family == AF_INET6 else { continue }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
        let text = String(cString: host)
        if family == AF_INET {
            if !text.hasPrefix("127.") && !text.hasPrefix("169.254.") && !v4.contains(text) { v4.append(text) }
        } else {
            let lower = text.lowercased()
            // Global addresses only: not loopback, link-local (fe80::/10) or scoped.
            if lower != "::1" && !["fe8", "fe9", "fea", "feb"].contains(where: lower.hasPrefix) && !lower.contains("%") && !v6.contains(text) {
                v6.append(text)
            }
        }
    }
    return (v4, Array(v6.prefix(2)))
}

var current: Session?
var pages: NWListener?
let rtc = RtcServer()

func showAddresses() {
    say("Sideinstall Web mDNS relay (Swift, link version 1)")
    let addresses = localAddresses()
    say(addresses.v4.isEmpty ? "Enter this device's Wi-Fi IPv4 address in the page (port \(pagePort))."
                             : "Enter this device's address in the page: \(addresses.v4.map { "\($0):\(pagePort)" }.joined(separator: " or "))")
    if !addresses.v6.isEmpty {
        say("  or over IPv6: \(addresses.v6.map { "[\($0)]:\(pagePort)" }.joined(separator: " or "))")
    }
    let all = addresses.v4 + addresses.v6
    guard !all.isEmpty else { return }
    var link = site.hasSuffix("/") ? String(site.dropLast()) : site
    link += "/#/devices?pair&helper=\(all.joined(separator: ","))"
    if rtc.listener != nil { link += "&rtc=\(rtc.offer)" }
    if let modules = qrModules(link) {
        say("Or scan this with the iPhone's camera: it opens the page and connects:")
        print(qrText(modules, color: isatty(1) != 0), terminator: "")
        #if canImport(PlaygroundSupport)
        PlaygroundPage.current.setLiveView(QRView(modules: modules, link: link))
        #endif
    }
    say(link)
}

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
        var from = ""
        if case .hostPort(let host, _) = conn.endpoint { from = "\(host)" }
        say(from == "127.0.0.1" ? "Page connected (WebRTC)." : "Page connected from \(from) (TCP).")
        let session = Session(page: conn) { current = nil }
        current = session
        session.start()
    }
    listener.stateUpdateHandler = { state in
        switch state {
        case .ready:
            if !rtc.start() { say("No WebRTC: can't listen on UDP port \(pagePort).") }
            showAddresses()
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
