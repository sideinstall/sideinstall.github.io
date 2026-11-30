#!/usr/bin/env python3
"""Sideinstall Web LAN helper: lets the web page pair an iPhone.

Run it on any computer or VM on the iPhone's Wi-Fi (Python 3, nothing to
install):

    curl -fsSL https://<site>/pair-helper.py | python3 -

It does only the two things Safari can't:

1. sends the mDNS announcement the page builds (so Settings › Privacy &
   Security › Developer Mode lists "Pair with Sideinstall Web"), and
2. accepts the iPhone's connection and passes its bytes to and from the page.

Pairing itself (keys, the code you type, SRP) runs in the page. This script
sees only the pair-setup exchange, never the code or the keys.

Link with the page, on the page's connection (port 50891):
  page → helper   "SIWH" | 1 | interface IPv4 (4) | u16 len | announce | u16 len | goodbye
  helper → page   "SIWA" | u8 len | version      advertising
                  "SIWD" | u8 len | iPhone IP    then raw bytes both ways
                  "SIWE" | u8 len | message      failed
The iPhone connects to port 50890.
"""

import socket
import struct
import sys
import threading

VERSION = "1"
PAGE_PORT = 50891
DEVICE_PORT = 50890
GROUP = ("224.0.0.251", 5353)
ANNOUNCE_EVERY = 2.0


def say(text):
    print(text, flush=True)


def lan_addresses():
    """IPv4 addresses other machines can reach (best effort, sends nothing)."""
    found = []
    for target in (("224.0.0.251", 5353), ("10.255.255.255", 1), ("8.8.8.8", 53)):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(target)
            ip = s.getsockname()[0]
            if ip not in found and not ip.startswith("127.") and ip != "0.0.0.0":
                found.append(ip)
        except OSError:
            pass
        finally:
            s.close()
    return found


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("the page disconnected")
        data += chunk
    return data


def frame(tag, text):
    raw = text.encode()[:255]
    return tag + bytes([len(raw)]) + raw


def listener(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(4)
    return s


def multicast_socket(interface):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(interface))
    except OSError as e:
        say(f"  (couldn't send multicast from {interface}: {e}; using the default interface)")
    return s


def advertise(sock, packet, stop):
    while not stop.is_set():
        try:
            sock.sendto(packet, GROUP)
            sock.sendto(packet, GROUP)
        except OSError as e:
            say(f"  mDNS send failed: {e}")
        stop.wait(ANNOUNCE_EVERY)


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def page_closed(page):
    """True once the page has hung up (it sends nothing while it waits)."""
    page.setblocking(False)
    try:
        return page.recv(1, socket.MSG_PEEK) == b""
    except BlockingIOError:
        return False
    except OSError:
        return True
    finally:
        page.setblocking(True)


def serve(page, devices):
    if recv_exact(page, 4) != b"SIWH":
        raise ValueError("not a Sideinstall Web page")
    version = recv_exact(page, 1)[0]
    if version != 1:
        page.sendall(frame(b"SIWE", f"helper {VERSION} doesn't speak link version {version}; get the latest helper"))
        return
    interface = socket.inet_ntoa(recv_exact(page, 4))
    announce = recv_exact(page, struct.unpack(">H", recv_exact(page, 2))[0])
    goodbye = recv_exact(page, struct.unpack(">H", recv_exact(page, 2))[0])

    stop = threading.Event()
    sock = multicast_socket(interface)
    thread = threading.Thread(target=advertise, args=(sock, announce, stop), daemon=True)
    thread.start()
    page.sendall(frame(b"SIWA", VERSION))
    say(f"Advertising on {interface}. On the iPhone: Settings › Privacy & Security › Developer Mode › Pair with …")

    device = None
    try:
        devices.settimeout(1.0)
        while device is None:
            try:
                device, (ip, _) = devices.accept()
            except socket.timeout:
                if page_closed(page):
                    say("The page went away; stopped advertising.")
                    return
        devices.settimeout(None)
        device.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        say(f"The iPhone connected from {ip}. Type the code the page shows.")
        page.sendall(frame(b"SIWD", ip))
        back = threading.Thread(target=pump, args=(device, page), daemon=True)
        back.start()
        pump(page, device)
        back.join()
        say("Pairing connection closed.")
    finally:
        stop.set()
        thread.join()
        try:
            sock.sendto(goodbye, GROUP)
        except OSError:
            pass
        sock.close()
        if device is not None:
            device.close()


def main():
    try:
        pages = listener(PAGE_PORT)
        devices = listener(DEVICE_PORT)
    except OSError as e:
        say(f"Can't open ports {PAGE_PORT} and {DEVICE_PORT}: {e}. Is the helper already running?")
        sys.exit(1)
    addresses = lan_addresses()
    say(f"Sideinstall Web helper {VERSION}")
    if addresses:
        say("Enter this machine's address in the page: " + " or ".join(addresses))
    else:
        say("Enter this machine's Wi-Fi/LAN IPv4 address in the page.")
    say("Waiting for the page… (Ctrl+C to quit)")
    while True:
        page, (who, _) = pages.accept()
        page.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        say(f"Page connected from {who}.")
        try:
            serve(page, devices)
        except (ConnectionError, ValueError) as e:
            say(f"Stopped: {e}")
        finally:
            page.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        say("")
