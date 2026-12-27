#!/usr/bin/env python3
"""scripts/tunnel_proxy.py - a pass-through proxy so a browser's traffic can be
captured on this Linux box.

Why this exists
---------------
eBPF capture (scripts/capture.sh) only sees programs running on THIS machine. When the
browser runs somewhere else - Edge on the Windows side of WSL2, Chrome on the laptop you
SSH'd in from, anything talking to a container - its packets never cross this box, so
there is nothing to capture. Point that browser at this proxy and they do.

What it is NOT: a man-in-the-middle proxy. There is no CA certificate, nothing is
decrypted or re-signed here. For HTTPS the browser sends "CONNECT host:443" (or a SOCKS5
request), this script opens a TCP connection to that host and then just copies bytes both
ways. The TLS session is still end-to-end between the browser and the real server, with
the real certificate. That is why it works with certificate pinning, HSTS and client
certificates - and why you need the browser's TLS key log (SSLKEYLOGFILE) to read the
capture afterwards. windows/capture-web.ps1 sets that up.

With --pcap FILE the proxy records the capture itself: every tunnel's bytes, written
as TCP packets with the real upstream addresses (see StreamRecorder). No root, no
tcpdump, and no dropped packets - a sniffer can miss segments during a fast page load,
and on WSL2 it does even with an idle kernel buffer. tshark then decrypts it with the
key log like any capture. scripts/capture_web.sh runs it this way.

Protocols accepted on the one listening port (detected from the first byte):
  - HTTP CONNECT  (browser flag --proxy-server=http://HOST:PORT)
  - SOCKS5, no auth, CONNECT command (--proxy-server=socks5://HOST:PORT); the browser
    sends host names, so DNS is resolved here, like the rest of the traffic
  - plain-HTTP proxy requests (GET http://site/...), forwarded as-is

Every tunnel is logged as one JSON line (time, client, target, bytes each way) to
--log, so you can see which hosts the page talked to even before decrypting anything.

Runs anywhere Python 3.8+ does, Windows included (standard library only):
windows/capture-web.ps1 -Capture local starts it on the Windows PC itself when there is
no Linux box in the path.

Safety: binds 127.0.0.1 by default. Anyone who can reach the port can use this box as an
open proxy, so binding another address needs --listen plus --allow-remote (inside a
container you need --listen 0.0.0.0 and publish the port to 127.0.0.1 on the host).

Usage:
  python3 scripts/tunnel_proxy.py                         # 127.0.0.1:8080
  python3 scripts/tunnel_proxy.py --port 8888 --log tunnels.jsonl --pcap upstream.pcap
  python3 scripts/tunnel_proxy.py --listen 0.0.0.0 --allow-remote   # in a container
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import signal
import socket
import struct
import sys
import time

# How long to wait for a client to finish its CONNECT / SOCKS request, and for the
# upstream connection to open. Generous: slow DNS shouldn't fail a page load.
HANDSHAKE_TIMEOUT = 30
CONNECT_TIMEOUT = 30
# Biggest request header we accept before the tunnel starts. A CONNECT line is tiny;
# this only bounds memory if something odd connects.
MAX_HEADER = 64 * 1024
# GET http://tunnel-proxy.check/ through the proxy answers "tunnel_proxy" (not logged).
HEALTH_HOST = "tunnel-proxy.check"


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class TunnelLog:
    """Appends one JSON object per finished tunnel. Mode 600: host names are private."""

    def __init__(self, path: str | None):
        self.fh = None
        if path:
            # os.open with 0o600 so the file is private even with a loose umask.
            import os
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            self.fh = os.fdopen(fd, "a", buffering=1)

    def write(self, rec: dict) -> None:
        line = json.dumps(rec, sort_keys=True)
        print(line, flush=True)
        if self.fh:
            self.fh.write(line + "\n")


class StreamRecorder:
    """Writes each tunnel's bytes into a pcap as if they had been sniffed on the wire.

    The proxy already holds every byte of the browser<->site TLS stream, in order. Rather
    than sniffing the same bytes again with tcpdump (needs root, and the kernel can drop
    packets during a fast page load - WSL2 does even with an idle buffer), this writes
    them out directly: a SYN/SYN-ACK/ACK, the data in sequence, a FIN each way, using the
    real upstream addresses and ports. tshark, Wireshark, editcap and REA read it like
    any capture, and the key log decrypts it the same way. Nothing can go missing.

    Format: classic pcap, LINKTYPE_RAW (101: packets start at the IPv4/IPv6 header).
    """

    LINKTYPE_RAW = 101
    MSS = 16000          # bytes of payload per synthetic segment

    def __init__(self, path: str):
        import os
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        self.fh = os.fdopen(fd, "wb")
        # magic, v2.4, tz 0, sigfigs 0, snaplen 262144, linktype RAW
        self.fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, self.LINKTYPE_RAW))
        self.fh.flush()

    @staticmethod
    def _csum(data: bytes) -> int:
        if len(data) % 2:
            data += b"\0"
        s = sum(struct.unpack(f"!{len(data) // 2}H", data))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return ~s & 0xFFFF

    def _packet(self, src, sport, dst, dport, seq, ack, flags, payload=b""):
        s_ip, d_ip = ipaddress.ip_address(src), ipaddress.ip_address(dst)
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                          5 << 4, flags, 65535, 0, 0) + payload
        if s_ip.version == 4:
            pseudo = s_ip.packed + d_ip.packed + struct.pack("!BBH", 0, 6, len(tcp))
        else:
            pseudo = s_ip.packed + d_ip.packed + struct.pack("!IxxxB", len(tcp), 6)
        tcp = tcp[:16] + struct.pack("!H", self._csum(pseudo + tcp)) + tcp[18:]
        if s_ip.version == 4:
            hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0,
                              s_ip.packed, d_ip.packed)
            hdr = hdr[:10] + struct.pack("!H", self._csum(hdr)) + hdr[12:]
        else:
            hdr = struct.pack("!IHBB16s16s", 0x60000000, len(tcp), 6, 64, s_ip.packed, d_ip.packed)
        pkt = hdr + tcp
        t = time.time()
        self.fh.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(pkt), len(pkt)) + pkt)

    last_error = None

    def safe(self, fn, *args):
        """Call a recorder method; a recording problem must never break the tunnel."""
        try:
            return fn(*args)
        except Exception as exc:  # noqa: BLE001 - logged in tunnels.jsonl instead
            self.last_error = f"{type(exc).__name__}: {exc}"
            return None

    def open(self, local: tuple, remote: tuple) -> dict:
        """Start a flow: handshake packets. Returns the flow state used by data()/close().

        local / remote are (host, port) as the socket reports them (IPv4 or IPv6).
        """
        (lh, lp), (rh, rp) = (local[0].split("%")[0], local[1]), (remote[0].split("%")[0], remote[1])
        flow = {"c": (lh, lp), "s": (rh, rp), "cseq": 1000, "sseq": 5000}
        F_SYN, F_ACK = 0x02, 0x10
        self._packet(lh, lp, rh, rp, flow["cseq"], 0, F_SYN)
        self._packet(rh, rp, lh, lp, flow["sseq"], flow["cseq"] + 1, F_SYN | F_ACK)
        flow["cseq"] += 1
        flow["sseq"] += 1
        self._packet(lh, lp, rh, rp, flow["cseq"], flow["sseq"], F_ACK)
        self.fh.flush()
        return flow

    def data(self, flow: dict, upstream: bool, payload: bytes) -> None:
        F_PSH_ACK = 0x18
        for i in range(0, len(payload), self.MSS):
            seg = payload[i:i + self.MSS]
            if upstream:
                (sh, sp), (dh, dp) = flow["c"], flow["s"]
                self._packet(sh, sp, dh, dp, flow["cseq"], flow["sseq"], F_PSH_ACK, seg)
                flow["cseq"] += len(seg)
            else:
                (sh, sp), (dh, dp) = flow["s"], flow["c"]
                self._packet(sh, sp, dh, dp, flow["sseq"], flow["cseq"], F_PSH_ACK, seg)
                flow["sseq"] += len(seg)
        self.fh.flush()

    def close(self, flow: dict) -> None:
        F_FIN_ACK = 0x11
        (lh, lp), (rh, rp) = flow["c"], flow["s"]
        self._packet(lh, lp, rh, rp, flow["cseq"], flow["sseq"], F_FIN_ACK)
        self._packet(rh, rp, lh, lp, flow["sseq"], flow["cseq"] + 1, F_FIN_ACK)
        self._packet(lh, lp, rh, rp, flow["cseq"] + 1, flow["sseq"] + 1, 0x10)
        self.fh.flush()


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, counter: list[int],
               tap=None) -> None:
    """Copy bytes one way until EOF, counting them. Half-closes the other side at EOF.

    tap(chunk), when given, sees every chunk before it is forwarded (the pcap recorder).
    """
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            counter[0] += len(chunk)
            if tap:
                tap(chunk)
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except (OSError, RuntimeError):
            pass


async def splice(c_reader, c_writer, u_reader, u_writer, tap_up=None, tap_down=None) -> tuple[int, int]:
    """Run both directions until both finish. Returns (bytes up, bytes down)."""
    up, down = [0], [0]
    await asyncio.gather(pipe(c_reader, u_writer, up, tap_up), pipe(u_reader, c_writer, down, tap_down))
    for w in (c_writer, u_writer):
        try:
            w.close()
        except OSError:
            pass
    return up[0], down[0]


def fmt_addr(sockaddr) -> str:
    """('1.2.3.4', 443) -> '1.2.3.4:443'; IPv6 -> '[2001:db8::1]:443'."""
    host, port = sockaddr[0], sockaddr[1]
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def parse_hostport(text: str, default_port: int) -> tuple[str, int]:
    """'host:443', '[::1]:443' or 'host' -> (host, port)."""
    text = text.strip()
    if text.startswith("["):  # IPv6 literal
        host, _, rest = text[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        return host, int(port)
    return text, default_port


async def read_socks5(reader, writer) -> tuple[str, int]:
    """SOCKS5 (RFC 1928), no-auth method, CONNECT only. Returns the target."""
    nmethods = (await reader.readexactly(1))[0]
    methods = await reader.readexactly(nmethods)
    if 0x00 not in methods:
        writer.write(b"\x05\xff")  # no acceptable method
        await writer.drain()
        raise ValueError("SOCKS5 client offered no 'no authentication' method")
    writer.write(b"\x05\x00")
    await writer.drain()
    ver, cmd, _rsv, atyp = await reader.readexactly(4)
    if ver != 5 or cmd != 1:
        writer.write(b"\x05\x07\x00\x01" + b"\x00" * 6)  # command not supported
        await writer.drain()
        raise ValueError(f"SOCKS5 command {cmd} not supported (only CONNECT)")
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
    elif atyp == 3:
        ln = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(ln)).decode("idna")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    else:
        raise ValueError(f"SOCKS5 address type {atyp} unknown")
    port = struct.unpack("!H", await reader.readexactly(2))[0]
    return host, port


async def read_http_head(reader, first: bytes) -> bytes:
    """Read up to the end of the HTTP request header (blank line)."""
    data = first
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(4096)
        if not chunk:
            raise ValueError("client closed before finishing its request header")
        data += chunk
        if len(data) > MAX_HEADER:
            raise ValueError("request header too large")
    return data


class Proxy:
    def __init__(self, log: TunnelLog, allow_ports: set[int] | None, recorder: "StreamRecorder | None" = None):
        self.log = log
        self.recorder = recorder
        self.allow_ports = allow_ports
        self.count = 0
        # Open client connections, so a stop can close them. Without this, asyncio's
        # server shutdown waits for every keep-alive tunnel to end by itself.
        self.active: set[asyncio.StreamWriter] = set()

    def close_all(self) -> None:
        for w in list(self.active):
            try:
                w.close()
            except OSError:
                pass

    async def handle(self, c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
        peer = c_writer.get_extra_info("peername")
        client = fmt_addr(peer) if peer else "?"
        rec = {"time": now(), "client": client}
        self.active.add(c_writer)
        try:
            try:
                first = await asyncio.wait_for(c_reader.readexactly(1), HANDSHAKE_TIMEOUT)
            except asyncio.IncompleteReadError:
                # Connected and closed without a byte: a port check (capture-web.ps1
                # does one before opening the browser). Nothing to log.
                c_writer.close()
                return
            leftover = b""
            if first == b"\x05":
                kind = "socks5"
                host, port = await asyncio.wait_for(read_socks5(c_reader, c_writer), HANDSHAKE_TIMEOUT)
            else:
                head = await asyncio.wait_for(read_http_head(c_reader, first), HANDSHAKE_TIMEOUT)
                header, _, leftover = head.partition(b"\r\n\r\n")
                lines = header.decode("latin-1").split("\r\n")
                method, target, _version = (lines[0].split(" ", 2) + ["", ""])[:3]
                if method.upper() == "CONNECT":
                    kind = "connect"
                    host, port = parse_hostport(target, 443)
                else:
                    # Plain http:// through the proxy: the request line carries an
                    # absolute URL. Forward the same bytes, minus the proxy-only header.
                    kind = "http"
                    from urllib.parse import urlsplit
                    u = urlsplit(target)
                    if u.scheme != "http" or not u.hostname:
                        raise ValueError(f"not a proxy request: {lines[0][:80]!r}")
                    host, port = u.hostname, u.port or 80
                    if host == HEALTH_HOST:
                        # capture-web.ps1 asks this before opening the browser, to be
                        # sure the port really is this proxy (an SSH forward accepts
                        # connections even when nothing listens at the other end).
                        c_writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\n"
                                       b"Connection: close\r\n\r\ntunnel_proxy\n")
                        await c_writer.drain()
                        c_writer.close()
                        return
                    kept = [ln for ln in lines[1:] if not ln.lower().startswith("proxy-connection:")]
                    path = u.path or "/"
                    if u.query:
                        path += "?" + u.query
                    leftover = ("\r\n".join([f"{method} {path} {_version}", *kept]) + "\r\n\r\n").encode("latin-1") + leftover
            rec.update(kind=kind, host=host, port=port)
            if self.allow_ports is not None and port not in self.allow_ports:
                raise PermissionError(f"port {port} not in --ports")

            u_reader, u_writer = await asyncio.wait_for(asyncio.open_connection(host, port), CONNECT_TIMEOUT)
            sock = u_writer.get_extra_info("sockname")
            upeer = u_writer.get_extra_info("peername")
            # The upstream addresses are what tcpdump records; logging them lets you
            # match a tunnel to its TCP stream in the capture.
            rec["local"] = fmt_addr(sock) if sock else None
            rec["remote"] = fmt_addr(upeer) if upeer else None
            if kind == "connect":
                c_writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            elif kind == "socks5":
                bind_ip = ipaddress.ip_address(sock[0]) if sock else ipaddress.ip_address("0.0.0.0")
                atyp = b"\x01" if bind_ip.version == 4 else b"\x04"
                c_writer.write(b"\x05\x00\x00" + atyp + bind_ip.packed + struct.pack("!H", sock[1] if sock else 0))
            await c_writer.drain()
            flow = None
            if self.recorder and sock and upeer:
                flow = self.recorder.safe(self.recorder.open, (sock[0], sock[1]), (upeer[0], upeer[1]))
                if flow is None:
                    rec["record_error"] = self.recorder.last_error
            tap_up = (lambda b: self.recorder.safe(self.recorder.data, flow, True, b)) if flow else None
            tap_down = (lambda b: self.recorder.safe(self.recorder.data, flow, False, b)) if flow else None
            if leftover:
                if tap_up:
                    tap_up(leftover)
                u_writer.write(leftover)
                await u_writer.drain()
            try:
                up, down = await splice(c_reader, c_writer, u_reader, u_writer, tap_up, tap_down)
            finally:
                if flow:
                    self.recorder.safe(self.recorder.close, flow)
            rec.update(bytes_up=up + len(leftover), bytes_down=down, ok=True)
        except Exception as exc:  # one bad client must never stop the proxy
            rec.update(ok=False, error=f"{type(exc).__name__}: {exc}")
            try:
                if rec.get("kind") == "connect" or "kind" not in rec:
                    c_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                c_writer.close()
            except OSError:
                pass
        finally:
            self.active.discard(c_writer)
        self.count += 1
        rec["end"] = now()
        self.log.write(rec)


def is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


async def main_async(args) -> int:
    log = TunnelLog(args.log)
    ports = {int(p) for p in args.ports.split(",")} if args.ports else None
    recorder = StreamRecorder(args.pcap) if args.pcap else None
    proxy = Proxy(log, ports, recorder)
    try:
        server = await asyncio.start_server(proxy.handle, args.listen, args.port)
    except OSError as exc:
        print(f"tunnel_proxy: can't listen on {args.listen}:{args.port}: {exc.strerror}. "
              "Another capture still running? Stop it, or pick another --port.", file=sys.stderr)
        return 1
    addrs = ", ".join(f"{s.getsockname()[0]}:{s.getsockname()[1]}" for s in server.sockets)
    print(f"tunnel_proxy listening on {addrs} (HTTP CONNECT + SOCKS5, pass-through, no TLS interception)",
          file=sys.stderr, flush=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # pragma: no cover - not on Linux
            pass
    if args.stop_file:
        # Windows has no SIGTERM for asyncio; capture-web.ps1 creates this file to ask
        # for a clean stop (open tunnels closed and logged, pcap closed).
        async def watch_stop_file():
            import os
            while not stop.is_set():
                if os.path.exists(args.stop_file):
                    stop.set()
                await asyncio.sleep(0.5)
        asyncio.ensure_future(watch_stop_file())
    if args.duration:
        try:
            await asyncio.wait_for(stop.wait(), args.duration)
        except asyncio.TimeoutError:
            pass
    else:
        await stop.wait()
    server.close()
    proxy.close_all()
    try:
        await asyncio.wait_for(server.wait_closed(), 5)
    except asyncio.TimeoutError:
        pass
    if recorder:
        recorder.fh.close()
    print(f"tunnel_proxy stopped after {proxy.count} tunnel(s)", file=sys.stderr)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", default="127.0.0.1", help="address to bind (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8080, help="port to bind (default 8080)")
    ap.add_argument("--allow-remote", action="store_true",
                    help="allow a non-loopback --listen address (it is an open proxy to anyone who can reach it)")
    ap.add_argument("--log", help="append one JSON line per tunnel to this file")
    ap.add_argument("--pcap", help="record every tunnel's bytes into this pcap (no root, no tcpdump, nothing dropped)")
    ap.add_argument("--ports", help="only tunnel to these destination ports, e.g. 443,80")
    ap.add_argument("--duration", type=int, help="stop after N seconds")
    ap.add_argument("--stop-file", help="stop cleanly when this file appears (used on Windows)")
    args = ap.parse_args(argv)
    if not is_loopback(args.listen) and not args.allow_remote:
        ap.error(f"--listen {args.listen} is reachable from other machines; add --allow-remote if you mean it "
                 "(in a container: --listen 0.0.0.0 --allow-remote, and publish with -p 127.0.0.1:PORT:PORT)")
    return asyncio.run(main_async(args))


if __name__ == "__main__":
    sys.exit(main())
