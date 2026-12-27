#!/usr/bin/env python3
"""scripts/web_assets.py - save the code a website served, out of a decrypted capture.

For a native app you point trace.sh at the app's files. For a website the "app" is the
JavaScript (and HTML, JSON config, source maps) the browser downloaded while you browsed
- and all of it is in the capture once it's decrypted. This pulls it out so
match_source.py can tie each request the page sent to the script line that built it.

What it handles
  HTTP/2 (most sites): request/response headers per stream, the body reassembled across
    DATA frames and decompressed (gzip, deflate, br, zstd - whatever this tshark build
    can undo; tshark does the decompression).
  HTTP/1.1: same, via tshark's own HTTP object export (chunked + gzip handled there).
  Source maps (.map) are saved as-is; match_source.py expands their original sources.
  A script that names a source map the browser never fetched (browsers only fetch maps
  with DevTools open) is listed in OUT-index.json under "unfetched_source_maps": fetching
  one yourself and dropping it in the folder turns minified hits into real file:line.

What it keeps: JavaScript, HTML, .json files, source maps, WebAssembly, XML and plain
text, up to --max-bytes each (default 20 MiB). Images, fonts, video, CSS and JSON API
answers are skipped (they don't build requests). Change with --all.

Output (folder mode 700, files 600):
  OUT/<host>/<path>         one file per response (query string hashed into the name)
  OUT-index.json            url, status, type, bytes, sha256, frame, saved path (kept
                            beside OUT, not in it, so it isn't searched as code)

Usage:
  python3 scripts/web_assets.py capture.pcapng --out case/assets
  python3 scripts/web_assets.py upstream.pcap --keylog keys.log --out assets
  python3 scripts/web_assets.py capture.pcapng --out assets --all --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from requests_from_pcap import as_list, find_first, hex_to_bytes, run_tshark  # noqa: E402

CODE_TYPES = ("javascript", "ecmascript", "html", "json", "wasm", "xml", "text/plain", "sourcemap")
CODE_EXT = (".js", ".mjs", ".cjs", ".html", ".htm", ".json", ".map", ".wasm", ".xml", ".txt", ".jsx", ".ts")
MAP_REF = re.compile(rb"[#@]\s*sourceMappingURL\s*=\s*([^\s'\"*]+)")


def wanted(ctype: str, path: str, keep_all: bool) -> bool:
    if keep_all:
        return True
    ctype = (ctype or "").lower()
    clean = path.split("?", 1)[0].lower()
    if "json" in ctype and not clean.endswith((".json", ".map")):
        # An API answer (data the server sent back), not code or a config file the page
        # loaded. It mentions the same URLs as the requests and would drown out the
        # real call sites. --all keeps these.
        return False
    if any(t in ctype for t in CODE_TYPES):
        return True
    return clean.endswith(CODE_EXT) and not ctype.startswith(("image/", "font/", "video/", "audio/"))


def safe_name(host: str, path: str) -> Path:
    """host + URL path -> a relative file path that can't escape the output folder."""
    path = path or "/"
    base, _, query = path.partition("?")
    parts = [p for p in base.split("/") if p not in ("", ".", "..")]
    parts = [re.sub(r"[^A-Za-z0-9._-]", "_", p)[:120] for p in parts]
    if not parts or base.endswith("/"):
        parts.append("index")
    if query:
        stem, dot, ext = parts[-1].rpartition(".")
        h = hashlib.sha256(query.encode()).hexdigest()[:8]
        parts[-1] = f"{stem}.q{h}.{ext}" if dot and stem else f"{parts[-1]}.q{h}"
    host = re.sub(r"[^A-Za-z0-9.-]", "_", host or "unknown-host")[:120]
    return Path(host, *parts)


def walk_items(obj, key):
    """Every value stored under `key` anywhere inside obj (tshark JSON nests freely)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key:
                yield v
            yield from walk_items(v, key)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk_items(v, key)


def decoded_body(stream_item: dict) -> bytes | None:
    """The final, decompressed body in an HTTP/2 DATA frame, if tshark built one here.

    tshark puts the whole reassembled body on the frame with END_STREAM, under
    "http2.body.fragments", and - when the body was compressed - the decompressed copy
    under a key named "Content-encoded entity body (br): N bytes -> M bytes".
    """
    for k, v in stream_item.items():
        if k.startswith("Content-encoded entity body") and isinstance(v, dict):
            data = v.get("http2.data.data")
            if data is not None:
                return hex_to_bytes(data)
    frags = stream_item.get("http2.body.fragments")
    if isinstance(frags, dict) and frags.get("http2.body.reassembled.data"):
        return hex_to_bytes(frags["http2.body.reassembled.data"])
    return None


def http2_responses(tshark: str, pcap: str, keylog: str | None) -> list[dict]:
    out = run_tshark(tshark, pcap, keylog, ["-Y", "http2", "-T", "json", "--no-duplicate-keys", "-J", "frame tcp http2"])
    packets = json.loads(out) if out.strip() else []
    streams: dict[tuple, dict] = {}
    for pkt in packets:
        layers = pkt["_source"]["layers"]
        frame = find_first(layers.get("frame"), "frame.number")
        tcp = find_first(layers.get("tcp"), "tcp.stream")
        for item in walk_items(layers.get("http2"), "http2.stream"):
            for st in as_list(item):
                if not isinstance(st, dict) or "http2.streamid" not in st:
                    continue
                key = (tcp, str(st.get("http2.streamid")))
                rec = streams.setdefault(key, {"headers_req": {}, "headers_resp": {}, "chunks": [], "body": None})
                ftype = str(st.get("http2.type"))
                if ftype == "1":  # HEADERS
                    hdrs = {}
                    for h in as_list(st.get("http2.header")):
                        if isinstance(h, dict):
                            hdrs[str(h.get("http2.header.name", "")).lower()] = str(h.get("http2.header.value", ""))
                    if ":status" in hdrs:
                        rec["headers_resp"].update(hdrs)
                    else:
                        rec["headers_req"].update(hdrs)
                        rec.setdefault("frame", frame)
                elif ftype == "0":  # DATA
                    if str(find_first(st, "http2.flags.end_stream")) in ("1", "True", "true"):
                        rec["ended"] = True
                    body = decoded_body(st)
                    if body is not None:
                        rec["body"] = body
                    else:
                        rec["chunks"].append(hex_to_bytes(st.get("http2.data.data")))
                    rec["last_frame"] = frame
    results = []
    for (tcp, sid), rec in streams.items():
        req, resp = rec["headers_req"], rec["headers_resp"]
        if not resp or not req.get(":path"):
            continue
        body = rec["body"]
        # No END_STREAM on the response: the capture stopped (or lost packets) before
        # the download finished. Keep what arrived - partial code still matches - but say so.
        partial = not rec.get("ended") and resp.get(":status", "").startswith("2") and \
            req.get(":method", "GET") != "HEAD"
        if body is None:
            # Not reassembled by tshark (one DATA frame, uncompressed): join what we saw.
            body = b"".join(rec["chunks"])
            enc = resp.get("content-encoding", "")
            if enc and enc != "identity" and body:
                body = None  # compressed and tshark couldn't undo it: don't save gibberish
        results.append({
            "proto": "http2", "tcp_stream": tcp, "stream": sid, "frame": rec.get("frame"),
            "host": req.get(":authority") or req.get("host", ""), "path": req.get(":path", ""),
            "method": req.get(":method", ""), "status": resp.get(":status"),
            "content_type": resp.get("content-type", ""), "body": body,
            "note": None if body is not None else f"body {resp.get('content-encoding')}-encoded and not decodable here",
            "partial": partial,
        })
    return results


def http1_responses(tshark: str, pcap: str, keylog: str | None) -> list[dict]:
    """HTTP/1.x bodies via tshark --export-objects (it de-chunks and gunzips)."""
    # Request line and host per TCP stream, in order, so each exported object (named by
    # its packet number) can be matched back to its URL.
    out = run_tshark(tshark, pcap, keylog, [
        "-Y", "http.response", "-T", "fields", "-E", "separator=\t",
        "-e", "frame.number", "-e", "tcp.stream", "-e", "http.response.code",
        "-e", "http.content_type", "-e", "http.request_in"])
    responses = [ln.split("\t") for ln in out.splitlines() if ln.strip()]
    if not responses:
        return []
    req_out = run_tshark(tshark, pcap, keylog, [
        "-Y", "http.request", "-T", "fields", "-E", "separator=\t",
        "-e", "frame.number", "-e", "http.host", "-e", "http.request.uri", "-e", "http.request.method"])
    reqs = {}
    for ln in req_out.splitlines():
        f = ln.split("\t")
        if len(f) >= 4:
            reqs[f[0]] = (f[1], f[2], f[3])
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [tshark, "-n", "-r", pcap, "-q", "--export-objects", f"http,{tmp}"]
        if keylog:
            cmd[1:1] = ["-o", f"tls.keylog_file:{keylog}"]
        subprocess.run(cmd, capture_output=True)
        exported = sorted(Path(tmp).iterdir(), key=lambda p: p.stat().st_mtime)
        by_name: dict[str, list[Path]] = {}
        for p in exported:
            # tshark names an object after the last URL segment, query included and
            # %-encoded ("current%3fkey=1"), adding (1), (2)... to repeats.
            base = unquote(re.sub(r"\(\d+\)$", "", p.name))
            by_name.setdefault(base, []).append(p)
        for f in responses:
            frame, tcp, code, ctype, req_in = (f + [""] * 5)[:5]
            host, uri, method = reqs.get(req_in, ("", "", ""))
            name = uri.rsplit("/", 1)[-1] or "/"
            cand = by_name.get(name) or by_name.get(unquote(name))
            body = cand.pop(0).read_bytes() if cand else None
            results.append({"proto": "http1", "tcp_stream": tcp, "frame": req_in or frame, "host": host,
                            "path": uri, "method": method, "status": code, "content_type": ctype,
                            "body": body, "note": None if body is not None else "not exported by tshark"})
    return results


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture", help="decrypted capture: pcapng with embedded keys, or any pcap + --keylog")
    ap.add_argument("--keylog", help="TLS key log, if the keys aren't embedded")
    ap.add_argument("--out", required=True, help="folder to write the files to")
    ap.add_argument("--all", action="store_true", help="keep every response type, not just code")
    ap.add_argument("--max-bytes", type=int, default=20 * 1024 * 1024)
    ap.add_argument("--json", action="store_true", help="print the index as JSON")
    ap.add_argument("--tshark", default=os.environ.get("TSHARK", "tshark"))
    args = ap.parse_args(argv)
    if not shutil.which(args.tshark):
        sys.exit("tshark not found (sudo apt-get install -y tshark)")

    responses = http2_responses(args.tshark, args.capture, args.keylog) + \
        http1_responses(args.tshark, args.capture, args.keylog)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    index, skipped, maps_wanted, saved_names = [], 0, {}, set()
    for r in sorted(responses, key=lambda r: int(r["frame"] or 0)):
        body = r.pop("body")
        if not wanted(r["content_type"], r["path"], args.all) or not str(r["status"]).startswith("2"):
            skipped += 1
            continue
        r["url"] = f"https://{r['host']}{r['path']}"
        if body is None:
            r["saved"] = None
            index.append(r)
            continue
        if not body:
            skipped += 1
            continue
        r["bytes"] = len(body)
        r["sha256"] = hashlib.sha256(body).hexdigest()
        if len(body) > args.max_bytes:
            r["saved"], r["note"] = None, f"over --max-bytes ({len(body)} bytes)"
            index.append(r)
            continue
        rel = safe_name(r["host"], r["path"])
        if rel.suffix == "" and "javascript" in r["content_type"]:
            rel = rel.with_suffix(".js")
        elif rel.suffix == "" and "html" in r["content_type"]:
            rel = rel.with_suffix(".html")
        while str(rel) in saved_names:  # same URL fetched twice with different content
            rel = rel.with_name(rel.stem + "_" + r["sha256"][:6] + rel.suffix)
        saved_names.add(str(rel))
        dest = out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(body)
        r["saved"] = str(rel)
        index.append(r)
        for m in MAP_REF.finditer(body[-4096:] if len(body) > 4096 else body):
            ref = m.group(1).decode("latin-1")
            if not ref.startswith("data:"):
                maps_wanted[ref] = r["url"]

    fetched = {Path(i["path"].split("?")[0]).name for i in index if i["path"].split("?")[0].endswith(".map")}
    unfetched = [{"map": ref, "from": src} for ref, src in maps_wanted.items() if Path(ref).name not in fetched]
    partial = [i["url"] for i in index if i.get("partial")]
    summary = {"responses_seen": len(responses), "saved": sum(1 for i in index if i.get("saved")),
               "partial": partial,
               "skipped_not_code": skipped, "unfetched_source_maps": unfetched, "files": index}
    index_path = out.parent / (out.name + "-index.json")
    with open(index_path, "w") as fh:
        json.dump(summary, fh, indent=2)
    os.chmod(index_path, 0o600)

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"{summary['saved']} code files saved to {out} "
              f"({len(responses)} responses seen, {skipped} images/fonts/styles/errors skipped)")
        for i in index:
            flag = i["saved"] or f"NOT SAVED: {i.get('note')}"
            if i.get("partial"):
                flag += "  PARTIAL (download not finished in the capture)"
            print(f"  {i['proto']:5}  {str(i.get('bytes', '-')):>8}  {i['url'][:70]:70}  {flag}")
        if partial:
            print(f"  {len(partial)} response(s) incomplete: browse a little longer before closing the"
                  " browser (or raise capture-web.ps1 -Seconds), and check tcpdump dropped nothing")
        if unfetched:
            print(f"  {len(unfetched)} source map(s) referenced but not downloaded (see the -index.json file);"
                  " save one next to its script for original file:line hits")
    return 0


if __name__ == "__main__":
    sys.exit(main())
