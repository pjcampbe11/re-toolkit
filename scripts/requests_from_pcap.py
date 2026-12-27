#!/usr/bin/env python3
"""
requests_from_pcap.py - list every outbound HTTP request in a capture, and flag the
ones that carry data.

This is the "what left, and where did it go" half of the workflow, done without an
AI model. It gives you a fixed, repeatable list to hold the agent's answer against:
if Codex says the app sent 12 data-carrying requests and this script says 14, you know
which two to go back for.

Input
  A capture file in any format tshark opens (pcap, pcapng, and their .gz forms,
  snoop, ERF and others). Two shapes work for TLS:
    - ecapture pcap/pcapng mode: encrypted packets plus the TLS secrets embedded as a
      pcapng Decryption Secrets Block (DSB). tshark reads the DSB and decrypts on its
      own, so nothing extra is needed.
    - any capture plus a separate NSS keylog file (ecapture keylog mode, or
      SSLKEYLOGFILE from a browser): pass --keylog PATH.
  Plain-HTTP captures work too; there is just nothing to decrypt. Compressed captures
  (.pcap.gz, .pcapng.gz) are read directly by tshark.

  Or a HAR file (.har, or any file whose content is HAR JSON): the format browsers'
  DevTools, Burp, Charles, Proxyman, Fiddler and mitmproxy (--set hardump=...) export. HAR is already decrypted, so no
  tshark is needed. Each entry becomes one record, with "frame" set to its 1-based
  position in the HAR so the rest of the toolkit can refer to it the same way. HAR has
  no TLS layer, so "sni" is always null, and the destination IP is serverIPAddress when
  the producer recorded it.

Output (one JSON object per line, ordered by frame number)
  frame, time (UTC, RFC 3339), proto (http1 / http2), tcp_stream, dst, dport,
  sni (TLS server name seen on that TCP stream), method, host, path,
  query_params (names only), content_type, body_bytes, body_sha256,
  body_keys (top-level JSON or form field names only), header_names,
  carries_data (true/false) and data_reasons (why it was flagged),
  initiator ("page": a web page sent it - it has Sec-Fetch-*/Referer/Origin headers;
  "other": a native app, or a browser's own background traffic) and page_origin
  (scheme://host of the page, from Origin/Referer; never the full URL).

  By default NO values are printed: no query values, no body text, no cookie or
  Authorization values. Captures from real apps hold tokens and personal data, and this
  output tends to get pasted into tickets and chats. --preview N adds the first N bytes
  of each body (as text, invalid UTF-8 replaced) when you need to look.

What "carries data" means here
  A request is flagged if any of these hold: it has a non-empty body; it has query
  parameters; it sends a Cookie or Authorization header; or the method is POST, PUT or
  PATCH. It's a broad net on purpose. A GET with ?device_id=... matters as much as a
  POST.

Not covered (say so in your notes rather than assume absence)
  - HTTP/3 / QUIC. tshark can dissect it with keys, but this script reads HTTP/1.x and
    HTTP/2 only.
  - Non-HTTP protocols inside TLS (MQTT, gRPC-Web is HTTP/2 so it IS covered, custom
    binary protocols). Use tshark or REA's inspect_packet_capture with your own fields.
  - Traffic ecapture didn't hook (a TLS library it has no module for, or a statically
    linked one it couldn't find). Missing rows are not proof nothing was sent.

Requires: tshark 4.x or newer on PATH (or --tshark PATH) for pcap/pcapng. Nothing
extra for HAR. Python 3.9+, stdlib only.

Usage
  python3 scripts/requests_from_pcap.py capture.pcapng > requests.jsonl
  python3 scripts/requests_from_pcap.py capture.pcapng --only-data --summary
  python3 scripts/requests_from_pcap.py capture.pcap --keylog keys.log --preview 200
  python3 scripts/requests_from_pcap.py session.har --summary
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

# Methods that send a body by definition. Flagged even if the body came through empty,
# because an empty POST to a tracking endpoint is still a beacon.
BODY_METHODS = {"POST", "PUT", "PATCH"}


# ----------------------------------------------------------------------------------------
# tshark plumbing
# ----------------------------------------------------------------------------------------
def run_tshark(tshark: str, pcap: str, keylog: str | None, extra: list[str]) -> str:
    """Run tshark on the capture and return stdout as text.

    -n turns off name resolution so tshark never makes DNS lookups for the addresses in
    the capture. That matters: resolving a captured IP would itself send traffic, and the
    output would change depending on the network you happen to run it on.
    """
    cmd = [tshark, "-n", "-r", pcap]
    if keylog:
        # Same effect as Wireshark's Preferences > Protocols > TLS > (Pre)-Master-Secret
        # log filename. Not needed for ecapture pcapng files: their keys are embedded.
        cmd += ["-o", f"tls.keylog_file:{keylog}"]
    cmd += extra
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        # tshark prints "Running as user root..." on stderr even on success, so only
        # surface stderr when the exit code says something actually failed.
        msg = proc.stderr.strip()
        if "permission to read" in msg.lower():
            # On Ubuntu 24.04+ the Wireshark AppArmor profile can confine tshark so it
            # can't read capture files outside a few allowed paths, even when the file
            # mode would allow it. Point the user at the fix instead of a bare error.
            msg += (
                "\n\nThe file is readable but tshark was denied by its AppArmor profile "
                "(common on Ubuntu 24.04+). Fix it one of these ways:\n"
                "  sudo aa-complain /usr/bin/tshark    # or /usr/sbin/tshark\n"
                "  # or copy the capture into an allowed path, e.g. $HOME or /tmp, and re-run"
            )
        sys.exit(f"tshark failed ({proc.returncode}): {msg}")
    return proc.stdout


def sni_by_stream(tshark: str, pcap: str, keylog: str | None) -> dict[str, str]:
    """Map each TCP stream number to the TLS server name in its ClientHello.

    SNI is the host name the app asked for before encryption started. It's a useful
    cross-check against the Host / :authority header: if they differ, something
    (domain fronting, a proxy, a CDN trick) is going on.
    """
    out = run_tshark(tshark, pcap, keylog, [
        "-Y", "tls.handshake.type == 1",
        "-T", "fields", "-e", "tcp.stream", "-e", "tls.handshake.extensions_server_name",
    ])
    result: dict[str, str] = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1]:
            result.setdefault(parts[0], parts[1])  # first ClientHello on the stream wins
    return result


def packets_json(tshark: str, pcap: str, keylog: str | None) -> list[dict]:
    """Decode every HTTP/1.x and HTTP/2 packet as JSON.

    --no-duplicate-keys makes tshark turn repeated fields (several HTTP/2 frames in one
    TCP segment, several headers) into lists instead of repeating the JSON key, which a
    JSON parser would silently collapse to the last value.
    """
    out = run_tshark(tshark, pcap, keylog, [
        "-Y", "http.request or http2",
        "-T", "json", "--no-duplicate-keys",
        "-J", "frame ip ipv6 tcp http http2",
    ])
    return json.loads(out) if out.strip() else []


# ----------------------------------------------------------------------------------------
# Small helpers for tshark's JSON shape
# ----------------------------------------------------------------------------------------
def as_list(value) -> list:
    """tshark gives a dict for one occurrence and a list for several. Normalise."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def find_first(node, key: str):
    """Depth-first search for the first value stored under `key` anywhere in `node`."""
    if isinstance(node, dict):
        if key in node:
            return node[key]
        for child in node.values():
            found = find_first(child, key)
            if found is not None:
                return found
    elif isinstance(node, list):
        for child in node:
            found = find_first(child, key)
            if found is not None:
                return found
    return None


def find_dicts_with(node, key: str) -> list[dict]:
    """Every dict anywhere in `node` that has `key`. Used to collect HTTP/2 frames."""
    hits = []
    if isinstance(node, dict):
        if key in node:
            hits.append(node)
        for child in node.values():
            hits.extend(find_dicts_with(child, key))
    elif isinstance(node, list):
        for child in node:
            hits.extend(find_dicts_with(child, key))
    return hits


def hex_to_bytes(value) -> bytes:
    """tshark prints byte fields as 'aa:bb:cc' in JSON and 'aabbcc' in fields mode."""
    if not value:
        return b""
    if isinstance(value, list):
        return b"".join(hex_to_bytes(v) for v in value)
    try:
        return bytes.fromhex(str(value).replace(":", ""))
    except ValueError:
        return b""


def epoch_to_rfc3339(epoch: str | None) -> str | None:
    """Packet time as RFC 3339 UTC.

    tshark up to 4.4 writes frame.time_epoch as seconds ("1797708251.916659357");
    tshark 4.6 (Ubuntu 26.04) writes it as an ISO 8601 string
    ("2026-12-19T19:24:11.916659357Z"). Accept both; keep microseconds.
    """
    if not epoch:
        return None
    text = str(epoch).strip()
    try:
        return datetime.fromtimestamp(float(text), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        pass
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?", text)
    if not m:
        return text   # unknown format: pass it through rather than fail the whole capture
    frac = (m.group(2) or "")[:6].ljust(6, "0")
    when = datetime.fromisoformat(f"{m.group(1)}.{frac}" + ("+00:00" if m.group(3) in (None, "Z") else m.group(3)))
    return when.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def body_field_names(body: bytes, content_type: str | None) -> list[str]:
    """Top-level field NAMES from a JSON or form body. Never the values.

    Names are enough to answer "is it sending my device id?" and they're what you grep
    the source for. Values stay out of the output unless --preview is used.
    """
    if not body:
        return []
    ctype = (content_type or "").lower()
    text = body.decode("utf-8", errors="replace")
    if "json" in ctype or text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except ValueError:
            return []
        if isinstance(parsed, dict):
            return sorted(parsed.keys())
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            return sorted(parsed[0].keys())
        return []
    if "x-www-form-urlencoded" in ctype:
        return sorted({k for k, _ in parse_qsl(text, keep_blank_values=True)})
    return []


# ----------------------------------------------------------------------------------------
# Building one record per request
# ----------------------------------------------------------------------------------------
def base_fields(layers: dict) -> dict:
    """Frame, time and destination fields shared by HTTP/1 and HTTP/2 records."""
    frame = layers.get("frame", {})
    ip = layers.get("ip") or layers.get("ipv6") or {}
    tcp = layers.get("tcp", {})
    if isinstance(ip, list):
        ip = ip[-1]  # tunnelled traffic: the innermost header is the real destination
    return {
        "frame": int(frame.get("frame.number", 0)),
        "time": epoch_to_rfc3339(frame.get("frame.time_epoch")),
        "tcp_stream": tcp.get("tcp.stream"),
        "dst": ip.get("ip.dst") or ip.get("ipv6.dst"),
        "dport": int(tcp["tcp.dstport"]) if tcp.get("tcp.dstport") else None,
    }


def finish(record: dict, body: bytes, headers: dict[str, str], preview: int) -> dict:
    """Fill in the derived fields and decide whether the request carries data."""
    split = urlsplit(record.get("path") or "")
    query_names = sorted({k for k, _ in parse_qsl(split.query, keep_blank_values=True)})
    record["path"] = split.path or record.get("path")
    record["query_params"] = query_names
    content_type = headers.get("content-type")
    record["content_type"] = content_type
    record["body_bytes"] = len(body)
    record["body_sha256"] = hashlib.sha256(body).hexdigest() if body else None
    record["body_keys"] = body_field_names(body, content_type)
    # Header names only, lower-cased and sorted, pseudo-headers (:path...) dropped.
    record["header_names"] = sorted(h for h in headers if not h.startswith(":"))
    # Who started it. A web page's requests carry fetch metadata (Sec-Fetch-*), and
    # usually a Referer or Origin; the browser's own housekeeping (updates, safe
    # browsing, sign-in, sync) and most native apps send none of them. Only the
    # page's origin is kept, never the full Referer URL.
    #   Sec-Fetch-Site: none      the browser itself, or a top-level page you typed in
    #   Sec-Fetch-Mode: navigate  ... the second case (opening the page)
    #   Sec-Fetch-Site: same-origin / same-site / cross-site   a page asked for it
    page_hint = next((headers[h] for h in ("origin", "referer") if headers.get(h) and headers[h] != "null"), None)
    site = headers.get("sec-fetch-site", "").lower()
    mode = headers.get("sec-fetch-mode", "").lower()
    if page_hint or site in ("same-origin", "same-site", "cross-site") or mode == "navigate":
        record["initiator"] = "page"
        ref = urlsplit(page_hint) if page_hint else None
        record["page_origin"] = f"{ref.scheme}://{ref.netloc}" if ref and ref.netloc else None
    else:
        record["initiator"] = "other"
        record["page_origin"] = None

    reasons = []
    if body:
        reasons.append("body")
    if query_names:
        reasons.append("query")
    if "cookie" in headers:
        reasons.append("cookie")
    if "authorization" in headers:
        reasons.append("authorization")
    if (record.get("method") or "").upper() in BODY_METHODS and not body:
        reasons.append("body-method")
    record["carries_data"] = bool(reasons)
    record["data_reasons"] = reasons
    if preview > 0 and body:
        record["body_preview"] = body[:preview].decode("utf-8", errors="replace")
    return record


def http1_records(pkt: dict, preview: int) -> list[dict]:
    """HTTP/1.x requests in one packet (usually one; more if the app pipelines)."""
    layers = pkt["_source"]["layers"]
    records = []
    for http in as_list(layers.get("http")):
        method = find_first(http, "http.request.method")
        if not method:
            continue  # a response, not a request
        # Header names: tshark stores each raw header line as "http.request.line".
        headers = {}
        for line in as_list(find_first(http, "http.request.line")):
            name, _, value = str(line).partition(":")
            headers[name.strip().lower()] = value.strip()
        record = base_fields(layers)
        record.update({
            "proto": "http1",
            "method": method,
            "host": find_first(http, "http.host"),
            "path": find_first(http, "http.request.uri"),
        })
        body = hex_to_bytes(find_first(http, "http.file_data"))
        records.append((record, body, headers))
    return [finish(r, b, h, preview) for r, b, h in records]


class Http2Streams:
    """Collects HTTP/2 request HEADERS and DATA frames and joins them per stream.

    In HTTP/2 the request headers and the body arrive in separate frames, often in
    separate packets, tied together by (TCP connection, HTTP/2 stream id). This class
    keeps a pending request for each pair until the client sets END_STREAM.
    """

    def __init__(self, preview: int):
        self.preview = preview
        self.pending: dict[tuple, dict] = {}   # (tcp_stream, h2_stream) -> state
        self.done: list[dict] = []

    def feed(self, pkt: dict) -> None:
        layers = pkt["_source"]["layers"]
        base = base_fields(layers)
        for frame in find_dicts_with(layers.get("http2"), "http2.type"):
            ftype = str(frame.get("http2.type"))
            sid = str(frame.get("http2.streamid"))
            key = (base["tcp_stream"], sid)
            end_stream = str(find_first(frame, "http2.flags.end_stream")) in ("1", "True", "true")

            if ftype == "1":  # HEADERS
                headers = {}
                for h in as_list(frame.get("http2.header")):
                    name = str(h.get("http2.header.name", "")).lower()
                    headers[name] = str(h.get("http2.header.value", ""))
                if ":method" not in headers:
                    # Response headers (:status) or trailers. A trailer on a pending
                    # request can still end the stream.
                    if end_stream and key in self.pending:
                        self._close(key)
                    continue
                record = dict(base)
                record.update({
                    "proto": "http2",
                    "method": headers.get(":method"),
                    "host": headers.get(":authority") or headers.get("host"),
                    "path": headers.get(":path"),
                })
                self.pending[key] = {"record": record, "headers": headers, "body": b""}
                if end_stream:
                    self._close(key)
            elif ftype == "0" and key in self.pending:  # DATA on a request we're tracking
                self.pending[key]["body"] += hex_to_bytes(frame.get("http2.data.data"))
                if end_stream:
                    self._close(key)

    def _close(self, key: tuple) -> None:
        state = self.pending.pop(key)
        self.done.append(finish(state["record"], state["body"], state["headers"], self.preview))

    def flush(self) -> list[dict]:
        """Requests whose stream never ended in the capture (capture stopped mid-upload).

        They're still reported, with whatever body arrived, and marked truncated.
        """
        for key in list(self.pending):
            self.pending[key]["record"]["truncated"] = True
            self._close(key)
        return self.done



# ----------------------------------------------------------------------------------------
# HAR input (already decrypted; no tshark needed)
# ----------------------------------------------------------------------------------------
def is_har(path: str) -> bool:
    """HAR by extension, or by content: a JSON object whose top key is "log"."""
    if path.lower().endswith(".har"):
        return True
    try:
        with open(path, "rb") as fh:
            head = fh.read(64).lstrip()
    except OSError:
        return False
    return head.startswith(b"{") and b'"log"' in head


def har_records(path: str, preview: int) -> list[dict]:
    """One record per HAR entry, in the same shape as the pcap records."""
    har = json.loads(Path(path).read_text(encoding="utf-8"))
    records = []
    for index, entry in enumerate(har.get("log", {}).get("entries", []), start=1):
        req = entry.get("request") or {}
        url = urlsplit(req.get("url", ""))
        headers = {str(h.get("name", "")).lower(): str(h.get("value", ""))
                   for h in req.get("headers") or []}
        post = req.get("postData") or {}
        text = post.get("text") or ""
        if post.get("encoding") == "base64":
            try:
                body = base64.b64decode(text)
            except ValueError:
                body = b""
        else:
            body = text.encode("utf-8")
        if not body and post.get("params"):
            # Some producers give form fields as params instead of text: rebuild them
            # as a form body so field names are still reported.
            body = urlencode([(p.get("name", ""), p.get("value", "")) for p in post["params"]]).encode()
        if post.get("mimeType") and "content-type" not in headers:
            headers["content-type"] = post["mimeType"]
        version = str(req.get("httpVersion", "")).lower()
        proto = "http2" if version in ("h2", "http/2", "http/2.0") else \
                "http3" if version in ("h3", "http/3", "http/3.0") else "http1"
        port = url.port or (443 if url.scheme == "https" else 80)
        record = {
            "frame": index,
            "time": entry.get("startedDateTime"),
            "tcp_stream": entry.get("connection"),
            "dst": entry.get("serverIPAddress") or None,
            "dport": port,
            "proto": proto,
            "method": req.get("method"),
            "host": headers.get("host") or headers.get(":authority") or url.hostname,
            "path": url.path + (f"?{url.query}" if url.query else ""),
            "source": "har",
            # HAR has no TLS handshake to read an SNI from; the URL scheme says whether
            # the request went over TLS.
            "scheme": url.scheme or None,
        }
        records.append(finish(record, body, headers, preview))
    for r in records:
        r["sni"] = None
    return records

# ----------------------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------------------
def extract(pcap: str, tshark: str = "tshark", keylog: str | None = None,
            preview: int = 0) -> list[dict]:
    """Return every HTTP request in the capture (pcap/pcapng or HAR), by frame."""
    if is_har(pcap):
        return har_records(pcap, preview)
    snis = sni_by_stream(tshark, pcap, keylog)
    h2 = Http2Streams(preview)
    records: list[dict] = []
    for pkt in packets_json(tshark, pcap, keylog):
        layers = pkt["_source"]["layers"]
        if "http" in layers:
            records.extend(http1_records(pkt, preview))
        if "http2" in layers:
            h2.feed(pkt)
    records.extend(h2.flush())
    for r in records:
        r["sni"] = snis.get(r.get("tcp_stream"))
    records.sort(key=lambda r: r["frame"])
    return records


def summary_table(records: list[dict]) -> str:
    """Readable table for a terminal. Values are never shown, only names."""
    lines = [f"{'frame':>6}  {'proto':5}  {'method':6}  {'host':28}  {'path':28}  why / fields"]
    for r in records:
        fields = ",".join(r["query_params"] + r["body_keys"]) or "-"
        why = "+".join(r["data_reasons"]) or "no data"
        lines.append(f"{r['frame']:>6}  {r['proto']:5}  {str(r['method']):6}  "
                     f"{str(r['host'])[:28]:28}  {str(r['path'])[:28]:28}  {why}: {fields}")
    flagged = sum(r["carries_data"] for r in records)
    lines.append(f"\n{len(records)} requests, {flagged} carry data")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("pcap", help="pcap/pcapng (ecapture output works as is) or a HAR file")
    ap.add_argument("--keylog", help="NSS keylog file, if the keys are not embedded in the capture")
    ap.add_argument("--tshark", default="tshark", help="tshark executable (default: from PATH)")
    ap.add_argument("--only-data", action="store_true", help="drop requests that carry no data")
    ap.add_argument("--preview", type=int, default=0, metavar="N",
                    help="include the first N bytes of each body (off by default: bodies hold secrets)")
    ap.add_argument("--summary", action="store_true", help="print a table instead of JSON lines")
    ap.add_argument("--initiator", choices=["page", "other"],
                    help="keep only requests a web page sent (page), or only the rest (other)")
    args = ap.parse_args()

    if not is_har(args.pcap) and not shutil.which(args.tshark):
        sys.exit(f"tshark not found ({args.tshark}). Install Wireshark/tshark 4.x or pass --tshark.")

    records = extract(args.pcap, args.tshark, args.keylog, args.preview)
    if args.only_data:
        records = [r for r in records if r["carries_data"]]
    if args.initiator:
        records = [r for r in records if r.get("initiator") == args.initiator]
    if args.summary:
        print(summary_table(records))
    else:
        for r in records:
            print(json.dumps(r, sort_keys=True))


if __name__ == "__main__":
    main()
