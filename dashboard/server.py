#!/usr/bin/env python3
"""
dashboard/server.py - local web dashboard for RE Toolkit.

Pick a capture and the app, press a playbook button, watch it run, read the results.
Playbooks are named combinations of the toolkit's steps (unpack, YARA rule sets, code
matching, hunt rule, VirusTotal, REA cross-check, graphify, report). The built-in ones
live in dashboard/playbooks.json; add your own there.

Run
  python3 dashboard/server.py                       # http://127.0.0.1:8765/?token=...
  python3 dashboard/server.py --port 9000 --root ~/cases --root ~/apps

Security model (it's a tool that reads untrusted apps; the dashboard itself must not be
the weak point)
  - Listens on 127.0.0.1 only. The one exception is --host 0.0.0.0 INSIDE a container
    (refused anywhere else), so `docker run -p 127.0.0.1:8765:8765` can reach it; the
    host side is still bound to loopback. Remotely: ssh -L 8765:127.0.0.1:8765 host.
  - A random token is generated at start and printed in the URL. Every API call must
    send it (X-RE-Toolkit-Token header). Without it, a web page open in another tab could
    POST to localhost and start scans: the token stops that (CSRF).
  - The Host header must be 127.0.0.1:PORT or localhost:PORT. That blocks DNS-rebinding
    attacks, where a remote site re-points its name at 127.0.0.1.
  - No shell, no free-form commands. Each step type builds a fixed argv in Python;
    playbooks.json can only combine step types and pick from the rule files in
    rules/yara/. Inputs are file paths, checked to exist and to sit inside the --root
    folders (default: the folder you started the server in, and the repo).
  - The VirusTotal key and the model settings/keys are never accepted from the browser.
    They come from the server's environment; a non-local model also needs the server
    flag --allow-remote-llm.
  - Run outputs are written mode 600 under runs/ (gitignored).
  - It doesn't capture. ecapture needs root, and a web server shouldn't run as root.
    The "Capture command" playbook prints the exact sudo command to run in a terminal.

Stdlib only.
"""
from __future__ import annotations

import argparse
import hmac
import json
import mimetypes
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SCRIPTS = REPO / "scripts"
RULES = REPO / "rules" / "yara"
STATIC = HERE / "static"
PY = sys.executable
MAX_VIEW_BYTES = 2 * 1024 * 1024   # biggest file the UI will display
MAX_PARALLEL_RUNS = 2


# ========================================================================================
# Steps: each step type turns the run's inputs into one or more fixed commands
# ========================================================================================
class StepError(Exception):
    """A step can't run with the inputs given (missing capture, etc.)."""


class Run:
    """One playbook execution: inputs, output folder, log, process, status."""

    def __init__(self, run_id: str, playbook: dict, inputs: dict, out: Path):
        self.id, self.playbook, self.inputs, self.out = run_id, playbook, inputs, out
        self.log_path = out / "run.log"
        self.status = "queued"        # queued, running, done, failed, cancelled
        self.started = time.time()
        self.finished: float | None = None
        self.proc: subprocess.Popen | None = None
        self.cancel_requested = False
        self.step_index = 0
        # State shared between steps: unpack changes where later steps search.
        self.search: list[str] = list(inputs.get("apps") or [])
        self.expanded_on_disk = False

    def to_json(self) -> dict:
        return {"id": self.id, "playbook": self.playbook["id"], "name": self.playbook["name"],
                "status": self.status, "started": self.started, "finished": self.finished,
                "step": self.step_index, "steps": len(self.playbook["steps"]),
                "inputs": self.inputs}


def rule_files(names: list[str] | None) -> list[str]:
    """Resolve rule set names to files in rules/yara/.

    None or ["all"] -> every rule file. [] -> none (a step that only runs the hunt rule).
    """
    available = {p.stem: p for p in sorted(RULES.glob("*.yar"))}
    if names is None or names == ["all"]:
        return [str(p) for p in available.values()]
    missing = [n for n in names if n not in available]
    if missing:
        raise StepError(f"unknown rule set(s): {', '.join(missing)} (have: {', '.join(available)})")
    return [str(available[n]) for n in names]


def need(run: Run, key: str, label: str):
    value = run.inputs.get(key)
    if not value:
        raise StepError(f"this step needs {label}")
    return value


CASE_PCAPS = ("upstream.pcap", "wire.pcap")


def case_keylog(capture: str | None) -> str | None:
    """A browser case's raw capture (upstream.pcap/wire.pcap from capture_web.sh) comes
    with its keys in keys.log next to it: use that when no key log was given, so every
    playbook (Quick triage, Full trace...) can read a browser case as it is."""
    if not capture or Path(capture).name not in CASE_PCAPS:
        return None
    k = Path(capture).parent / "keys.log"
    return str(k) if k.is_file() else None


def find_cases(roots: list[Path], max_depth: int = 4, limit: int = 200) -> list[dict]:
    """Browser case folders (capture_web.sh / capture-web.ps1) under the allowed roots.

    A case is a folder holding upstream.pcap or wire.pcap. The walk is bounded (depth,
    folder count, result count) and skips hidden folders and run outputs, so a large
    root can't stall the dashboard. Only names, sizes and counts are returned.
    """
    cases, seen, visited = [], set(), 0
    skip = {"node_modules", "unpacked", "assets", "trace", "__pycache__", "runs"}
    for root in roots:
        stack = [(root, 0)]
        while stack and len(cases) < limit and visited < 20000:
            d, depth = stack.pop()
            visited += 1
            try:
                children = list(d.iterdir())
            except OSError:
                continue
            names = {c.name for c in children}
            pcap = next((n for n in CASE_PCAPS if n in names), None)
            if pcap and d not in seen:
                seen.add(d)
                cases.append(describe_case(d, pcap))
            if depth < max_depth:
                for c in children:
                    if c.is_dir() and not c.name.startswith(".") and c.name not in skip and not c.is_symlink():
                        stack.append((c, depth + 1))
    return sorted(cases, key=lambda c: c["modified"], reverse=True)


def describe_case(d: Path, pcap: str) -> dict:
    keys = d / "keys.log"
    secrets = 0
    if keys.is_file():
        with open(keys, "rb") as fh:
            secrets = sum(1 for line in fh if line[:1].isalpha() and b"_SECRET" in line or line.startswith(b"CLIENT_RANDOM"))
    info = {}
    for meta in ("case.json", "manifest.json"):
        try:
            info.update(json.loads((d / meta).read_text(encoding="utf-8-sig")))
        except (OSError, ValueError):
            pass
    tunnels = 0
    try:
        with open(d / "tunnels.jsonl", "rb") as fh:
            tunnels = sum(1 for _ in fh)
    except OSError:
        pass
    p = d / pcap
    return {
        "path": str(d), "capture": str(p), "bytes": p.stat().st_size, "modified": p.stat().st_mtime,
        "keylog": keys.is_file(), "secrets": secrets, "tunnels": tunnels,
        "program": info.get("program"), "browser": info.get("browser"),
        "urls": [str(u)[:200] for u in (info.get("urls") or [])][:5], "mode": info.get("mode"),
        "traced": (d / "trace" / "report.md").is_file(),
    }


def commands_for(step: dict, run: Run) -> list[tuple[list[str], str | None]]:
    """Return [(argv, stdout_file_or_None)] for one step. None means: into the log."""
    t, out = step["type"], run.out
    capture = run.inputs.get("capture")
    keylog_path = run.inputs.get("keylog") or case_keylog(capture)
    keylog = ["--keylog", keylog_path] if keylog_path else []

    if t == "doctor":
        return [(["bash", str(SCRIPTS / "doctor.sh")], None)]

    if t == "requests":
        need(run, "capture", "a capture file (pcap, pcapng or HAR)")
        # "initiator": "page" keeps only what a web page sent (browser cases).
        who = ["--initiator", step["initiator"]] if step.get("initiator") in ("page", "other") else []
        return [([PY, str(SCRIPTS / "requests_from_pcap.py"), capture, *keylog, *who], str(out / "requests.jsonl")),
                ([PY, str(SCRIPTS / "requests_from_pcap.py"), capture, *keylog, *who, "--summary"], None)]

    if t == "web_assets":
        # The JavaScript/HTML a site served, pulled out of the decrypted capture.
        need(run, "capture", "a capture file")
        return [([PY, str(SCRIPTS / "web_assets.py"), capture, *keylog, "--out", str(out / "assets")], None)]

    if t == "unpack":
        apps = need(run, "apps", "at least one app path")
        run.search, run.expanded_on_disk = [str(out / "unpacked")], True
        return [([PY, str(SCRIPTS / "unpack.py"), *apps, "--out", str(out / "unpacked")], None)]

    if t == "match":
        need(run, "apps", "at least one app path")
        if not (out / "requests.jsonl").exists():
            raise StepError("match needs a 'requests' step before it (and a capture file)")
        extra = ["--no-expand"] if run.expanded_on_disk else []
        only = [] if step.get("all") else ["--only-data"]
        base = [PY, str(SCRIPTS / "match_source.py"), str(out / "requests.jsonl"), *run.search, *only, *extra]
        return [(base, str(out / "matches.json")), (base + ["--format", "markdown"], str(out / "matches.md")),
                ([PY, "-c", MATCH_SUMMARY, str(out / "matches.json")], None)]

    if t == "hunt":
        if not (out / "requests.jsonl").exists():
            raise StepError("the hunt rule needs a 'requests' step before it (and a capture file)")
        return [([PY, str(SCRIPTS / "yara_from_requests.py"), str(out / "requests.jsonl"), "--only-data"],
                 str(out / "hunt.yar")),
                (["grep", "-c", "^rule ", str(out / "hunt.yar")], None)]

    if t == "yara":
        need(run, "apps", "at least one app path")
        yara = shutil.which("yara")
        if not yara:
            raise StepError("yara is not installed (sudo apt install yara)")
        rules = rule_files(step.get("rules"))
        if step.get("hunt"):
            if not (out / "hunt.yar").exists():
                raise StepError("the hunt rule isn't built yet: put a 'hunt' step before this one")
            rules.append(str(out / "hunt.yar"))
        if not rules:
            raise StepError("no YARA rules selected")
        (out / "yara.txt").unlink(missing_ok=True)   # each yara step reports its own hits
        # yara takes RULES... TARGET: one call per target, output appended to yara.txt.
        cmds = []
        for target in run.search:
            cmds.append(([yara, "-w", "-r", *rules, target], str(out / "yara.txt") + "+"))
        cmds.append((["cat", str(out / "yara.txt")], None))
        return cmds

    if t == "vt":
        live = bool(step.get("live"))
        if live and not os.environ.get("VT_API_KEY"):
            raise StepError("live VirusTotal needs VT_API_KEY in the dashboard's environment "
                            "(export it before starting the server; it's never taken from the browser)")
        args = [PY, str(SCRIPTS / "vt_enrich.py")]
        if (out / "requests.jsonl").exists():
            args += ["--requests", str(out / "requests.jsonl")]
        if run.search:
            args += ["--files", *run.search, "--binaries-only"]
        if run.inputs.get("hashes"):
            args += ["--hash", *run.inputs["hashes"]]
        if len(args) == 2:
            raise StepError("VirusTotal needs a capture, app paths or hashes")
        args += ["--cache-dir", str(REPO / ".vt-cache")]
        if not live:
            return [(args + ["--dry-run"], str(out / "vt_plan.json")),
                    (["cat", str(out / "vt_plan.json")], None)]
        return [(args, str(out / "vt.json")), (args + ["--summary"], None)]

    if t == "rea":
        need(run, "capture", "a capture file")
        rea = shutil.which("rea")
        if not rea:
            raise StepError("rea is not installed (bash scripts/setup.sh)")
        if is_har(capture):
            return [([rea, "inspect-web-network-capture", capture, "har", "--json"], str(out / "rea_har.json")),
                    ([PY, "-c", REA_SUMMARY, "har", str(out / "rea_har.json")], None)]
        return [([rea, "inspect-pcap-capture", capture, "--json"], str(out / "rea_pcap.json")),
                ([PY, "-c", REA_SUMMARY, "pcap", str(out / "rea_pcap.json")], None)]

    if t == "graphify":
        apps = need(run, "apps", "an app source folder")
        gfy = shutil.which("graphify")
        if not gfy:
            raise StepError("graphify is not installed (uv tool install graphifyy)")
        folders = [a for a in apps if Path(a).is_dir()]
        if not folders:
            raise StepError("graphify needs a source folder, not a file")
        # graphify writes graphify-out/ inside the folder it maps; copy the source into
        # the run folder first so the user's tree isn't modified.
        cmds = []
        for i, folder in enumerate(folders):
            dest = out / f"graph-{i}"
            cmds.append((["cp", "-r", folder, str(dest)], None))
            cmds.append(([gfy, "extract", str(dest), "--code-only"], None))
            # GRAPHIFY_BACKEND=none: cluster and write GRAPH_REPORT.md with no LLM call.
            cmds.append((["env", "GRAPHIFY_BACKEND=none", gfy, "cluster-only", str(dest)], None))
            cmds.append((["cp", str(dest / "graphify-out" / "GRAPH_REPORT.md"),
                          str(out / ("graph-report.md" if i == 0 else f"graph-report-{i}.md"))], None))
        return cmds

    if t == "report":
        return [([PY, str(SCRIPTS / "build_report.py"), str(out)], str(out / "report.md")),
                (["echo", f"report: {out / 'report.md'}"], None)]

    if t == "trace":
        apps = need(run, "apps", "at least one app path")
        need(run, "capture", "a capture file")
        args = ["bash", str(SCRIPTS / "trace.sh"), "--pcap", capture, "--out", str(out)]
        for a in apps:
            args += ["--app", a]
        if run.inputs.get("keylog"):
            args += ["--keylog", run.inputs["keylog"]]
        if step.get("vt"):
            if not os.environ.get("VT_API_KEY"):
                raise StepError("live VirusTotal needs VT_API_KEY in the dashboard's environment")
            args.append("--vt")
        if step.get("capa"):
            args.append("--capa")
        if step.get("mobile"):
            args.append("--mobile")
        return [(args, None)]

    if t == "llm":
        if not (out / "matches.json").exists():
            raise StepError("the model review needs 'requests' and 'match' steps before it")
        args = [PY, str(SCRIPTS / "llm_review.py"), str(out)]
        for a in run.inputs.get("apps") or []:
            args += ["--app", a]
        if LLM_SETTINGS["allow_remote"]:
            args.append("--allow-remote")
        if step.get("dry_run"):
            args.append("--dry-run")
        return [(args, None)]

    if t == "mitre":
        # ATT&CK + ATLAS from whatever the earlier steps produced (requests, YARA, capa).
        if not any((out / f).exists() for f in ("requests.jsonl", "yara.txt", "capa")):
            raise StepError("the MITRE mapping needs a 'requests', 'yara' or 'capa' step before it")
        args = [PY, str(SCRIPTS / "mitre_map.py"), str(out)] + (["--mobile"] if step.get("mobile") else [])
        return [(args, None), (["cat", str(out / "mitre.md")], None)]

    if t == "maltego":
        if not (out / "requests.jsonl").exists():
            raise StepError("the Maltego export needs a 'requests' step before it (and a capture file)")
        return [([PY, str(SCRIPTS / "export_maltego.py"), str(out)], None),
                (["cat", str(out / "maltego.csv")], None)]

    if t == "capa":
        need(run, "apps", "at least one app path")
        if not shutil.which("capa"):
            raise StepError("capa is not installed (sudo bash scripts/setup_re.sh --yes --only capa)")
        args = [PY, str(SCRIPTS / "capa_batch.py"), *run.search, "--out", str(out / "capa"),
                "--max", str(int(step.get("max", 3)))]
        if (out / "matches.json").exists():
            args += ["--matches", str(out / "matches.json")]
        return [(args, None)]

    if t == "symbols":
        need(run, "apps", "at least one app path (Windows PE files: EXE, DLL, SYS)")
        # Downloads matching PDBs from the symbol server in $_NT_SYMBOL_PATH (default:
        # Microsoft's public server); only PE files are looked at.
        return [([PY, str(SCRIPTS / "fetch_pdb.py"), *run.search, "--json"], str(out / "pdb.jsonl")),
                ([PY, "-c", PDB_SUMMARY, str(out / "pdb.jsonl")], None)]

    if t == "web_trace":
        # A browser case folder (capture_web.sh + windows/capture-web.ps1): give the
        # dashboard its upstream.pcap (or wire.pcap / capture.pcapng); keys.log is read
        # from the same folder unless a key log is given.
        need(run, "capture", "the case's upstream.pcap (or capture.pcapng)")
        args = ["bash", str(SCRIPTS / "trace_web.sh"), str(Path(capture).parent), "--out", str(out)]
        if run.inputs.get("keylog"):
            args += ["--keylog", run.inputs["keylog"]]
        for a in run.inputs.get("apps") or []:
            args += ["--app", a]
        if step.get("include_browser"):
            args.append("--include-browser")
        return [(args, None)]

    if t == "web_capture_cmd":
        # Commands only: the proxy is a long-running listener, so it belongs in a terminal.
        return [(["bash", str(SCRIPTS / "capture_web.sh"), "--dry-run", "--case", "cases/web1"], None),
                (["echo", WEB_CAPTURE_HELP], None)]

    if t == "capture_cmd":
        args = ["bash", str(SCRIPTS / "capture.sh"), "--dry-run"]
        if run.inputs.get("pid"):
            args += ["--pid", str(run.inputs["pid"])]
        return [(args, None),
                (["echo", "Run that as root in a terminal (sudo bash scripts/capture.sh ...). "
                          "The dashboard never captures itself."], None)]

    raise StepError(f"unknown step type: {t}")


STEP_TYPES = {"doctor", "requests", "unpack", "match", "hunt", "yara", "vt", "rea",
              "graphify", "report", "trace", "capture_cmd", "llm", "mitre", "maltego", "capa", "symbols",
              "web_trace", "web_capture_cmd", "web_assets"}

WEB_CAPTURE_HELP = """Browse on Windows, capture here. In a terminal on this box:
  bash scripts/capture_web.sh --case cases/web1
Then in PowerShell on the Windows PC (pick the line for how you reach this box):
  WSL2:      .\\windows\\capture-web.ps1 -Proxy 127.0.0.1:8080 -Url https://SITE -SendTo wsl:~/re-toolkit/cases/web1
  SSH/cloud: .\\windows\\capture-web.ps1 -SshTunnel you@this-box -Url https://SITE -SendTo you@this-box:re-toolkit/cases/web1
  Container: .\\windows\\capture-web.ps1 -Proxy 127.0.0.1:8080 -Url https://SITE -SendTo C:\\path\\mounted\\as\\cases\\web1
Then run the Web trace playbook on cases/web1/upstream.pcap. docs/web-capture.md has the details."""


PDB_SUMMARY = """
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
for r in rows:
    print(f"{r['file']}: {r.get('pdb_name', '-')} {r.get('status')}")
print(f'{len(rows)} PE file(s)')
"""


# Model review settings come from the server's environment and command line only,
# never from the browser: RE_TOOLKIT_LLM_PROVIDER / _MODEL / _BASE_URL and the provider's
# key variable. A non-local endpoint also needs the server flag --allow-remote-llm.
LLM_SETTINGS = {"allow_remote": False}


def llm_status() -> dict:
    sys.path.insert(0, str(SCRIPTS))
    import llm_review  # noqa: E402  (stdlib-only module in this repo)
    provider = os.environ.get("RE_TOOLKIT_LLM_PROVIDER", "ollama")
    base = os.environ.get("RE_TOOLKIT_LLM_BASE_URL") or llm_review.DEFAULT_URLS.get(provider, "")
    key_env = llm_review.KEY_ENV.get(provider, "")
    local = llm_review.is_local(base)
    return {"provider": provider, "model": os.environ.get("RE_TOOLKIT_LLM_MODEL", ""), "base_url": base,
            "local": local, "key_set": bool(os.environ.get("RE_TOOLKIT_LLM_API_KEY") or os.environ.get(key_env or "-")),
            "allow_remote": LLM_SETTINGS["allow_remote"],
            "ready": bool(os.environ.get("RE_TOOLKIT_LLM_MODEL")) and (local or LLM_SETTINGS["allow_remote"])}

MATCH_SUMMARY = r"""
import json, sys
for r in json.load(open(sys.argv[1]))["results"]:
    c = r["candidates"][0] if r["candidates"] else None
    where = c["best_hit"]["at"] if c else "(no candidate)"
    print(f"{r['request']:>10}  {r['summary'][:50]:50}  ->  {where}")
"""

REA_SUMMARY = r"""
import json, sys
kind, path = sys.argv[1], sys.argv[2]
n = json.load(open(path)).get("normalized_result") or {}
if kind == "har":
    print(f"REA: {n.get('total_records')} HAR records, schema-valid")
else:
    print(f"REA: {n.get('http_request_uri_count')} request URIs, {n.get('tls_sni_count')} TLS server names, "
          f"coverage {n.get('coverage')}")
"""


def is_har(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096).lstrip()
    except OSError:
        return False
    return head.startswith(b"{") and b'"log"' in head


# ========================================================================================
# Browser capture: the recording proxy, started and stopped from the dashboard
# ========================================================================================
CASE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class CaptureManager:
    """Runs scripts/tunnel_proxy.py for one browser case at a time.

    The proxy needs no root (it records the tunnels it carries itself), so unlike
    ecapture it can be started from here. It listens on the server's 127.0.0.1 only
    (inside a container: 0.0.0.0, published to the host's 127.0.0.1), so the browser on
    your PC reaches it the same way it reaches the dashboard: WSL2's localhost
    forwarding, or an SSH -L forward. The case folder lands under --capture-dir, inside
    the allowed roots, so the Browser cases panel and every playbook can read it.
    """

    def __init__(self, cases_dir: Path, port: int, listen: str, dash_port: int):
        self.cases_dir, self.port, self.listen, self.dash_port = cases_dir, port, listen, dash_port
        self.proc: subprocess.Popen | None = None
        self.case: Path | None = None
        self.started: str | None = None
        self.lock = threading.Lock()

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self, name: str | None) -> dict:
        with self.lock:
            if self.running():
                raise StepError(f"a capture is already running ({self.case}); stop it first")
            name = (name or "").strip() or "web-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            if not CASE_NAME.match(name):
                raise StepError("case name: letters, digits, '.', '_' and '-' only (up to 64)")
            case = self.cases_dir / name
            if (case / "upstream.pcap").exists():
                raise StepError(f"{case} already holds a capture; pick another name")
            case.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(case, 0o700)
            (case / ".stop").unlink(missing_ok=True)
            argv = [PY, str(SCRIPTS / "tunnel_proxy.py"), "--listen", self.listen, "--port", str(self.port),
                    "--pcap", str(case / "upstream.pcap"), "--log", str(case / "tunnels.jsonl"),
                    "--stop-file", str(case / ".stop")]
            if self.listen != "127.0.0.1":
                argv.append("--allow-remote")
            log = open(case / "proxy.log", "ab")
            self.proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=log, start_new_session=True)
            log.close()
            self.case, self.started = case, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            # Up within a few seconds, or report why not (port in use...).
            for _ in range(40):
                if self.proc.poll() is not None:
                    err = (case / "proxy.log").read_text(errors="replace").strip().splitlines()[-1:] or ["?"]
                    self.proc = None
                    raise StepError(f"the proxy didn't start: {err[0]}")
                try:
                    socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                    break
                except OSError:
                    time.sleep(0.1)
            return self.status()

    def stop(self) -> dict:
        with self.lock:
            if not self.running():
                raise StepError("no capture is running")
            (self.case / ".stop").touch()
            try:
                self.proc.wait(15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
            (self.case / ".stop").unlink(missing_ok=True)
            pcap = self.case / "upstream.pcap"
            manifest = {"kind": "web", "mode": "recording proxy (dashboard)", "started": self.started,
                        "stopped": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "proxy": f"{self.listen}:{self.port}", "pcap": "upstream.pcap",
                        "pcap_bytes": pcap.stat().st_size if pcap.exists() else 0}
            (self.case / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
            self.proc = None
            return self.status()

    def status(self) -> dict:
        case = self.case
        info = {"running": self.running(), "port": self.port, "dashboard_port": self.dash_port,
                "cases_dir": str(self.cases_dir), "case": str(case) if case else None, "started": self.started}
        if case:
            d = describe_case(case, "upstream.pcap") if (case / "upstream.pcap").exists() else {}
            info.update({k: d.get(k) for k in ("bytes", "tunnels", "keylog", "secrets", "traced", "capture")})
        return info

    def shutdown(self) -> None:
        if self.running():
            try:
                self.stop()
            except StepError:
                pass


# ========================================================================================
# Running playbooks
# ========================================================================================
class Runner:
    def __init__(self, runs_dir: Path):
        self.runs_dir = runs_dir
        self.runs: dict[str, Run] = {}
        self.lock = threading.Lock()

    def active(self) -> int:
        return sum(r.status in ("queued", "running") for r in self.runs.values())

    def start(self, playbook: dict, inputs: dict) -> Run:
        with self.lock:
            if self.active() >= MAX_PARALLEL_RUNS:
                raise StepError(f"{MAX_PARALLEL_RUNS} runs already in progress; wait or cancel one")
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            run_id = f"{stamp}-{playbook['id']}-{secrets.token_hex(2)}"
            out = self.runs_dir / run_id
            out.mkdir(parents=True, mode=0o700)
            run = Run(run_id, playbook, inputs, out)
            (out / "run.json").write_text(json.dumps(run.to_json(), indent=2))
            self.runs[run_id] = run
        threading.Thread(target=self._execute, args=(run,), daemon=True).start()
        return run

    def _log(self, run: Run, text: str) -> None:
        with run.log_path.open("a", encoding="utf-8") as fh:
            fh.write(text)

    def _execute(self, run: Run) -> None:
        os.umask(0o077)
        run.status = "running"
        self._log(run, f"== {run.playbook['name']} ==\n{run.playbook.get('description', '')}\n")
        env = dict(os.environ, PYTHONUNBUFFERED="1")
        try:
            for i, step in enumerate(run.playbook["steps"], start=1):
                run.step_index = i
                self._log(run, f"\n[{i}/{len(run.playbook['steps'])}] {step.get('label') or step['type']}\n")
                try:
                    cmds = commands_for(step, run)
                except StepError as err:
                    if step.get("optional"):
                        self._log(run, f"  skipped: {err}\n")
                        continue
                    raise
                for argv, stdout_file in cmds:
                    if run.cancel_requested:
                        raise StepError("cancelled")
                    shown = " ".join(a if " " not in a else repr(a) for a in argv)
                    if argv[:2] != [PY, "-c"]:
                        self._log(run, f"$ {shown}\n")
                    code = self._run_one(run, argv, stdout_file, env)
                    if code != 0 and step["type"] == "doctor":
                        self._log(run, "  (doctor found problems: see FAIL lines above)\n")
                        continue
                    if code != 0 and not step.get("optional"):
                        # grep -c exits 1 for zero matches; yara exits 1 on no rules
                        # matched in some builds. Only treat >1 as a hard failure there.
                        if argv[0] in ("grep",) or (argv[0].endswith("yara") and code == 1):
                            continue
                        raise StepError(f"command failed with exit code {code}")
            run.status = "done"
            self._log(run, "\nDone.\n")
        except StepError as err:
            run.status = "cancelled" if run.cancel_requested else "failed"
            self._log(run, f"\nStopped: {err}\n")
        except Exception as err:  # never let a run thread die silently
            run.status = "failed"
            self._log(run, f"\nInternal error: {type(err).__name__}: {err}\n")
        finally:
            run.finished = time.time()
            (run.out / "run.json").write_text(json.dumps(run.to_json(), indent=2))

    def _run_one(self, run: Run, argv: list[str], stdout_file: str | None, env: dict) -> int:
        """Run one command. stdout to a file (append if name ends with '+') or the log."""
        with run.log_path.open("a", encoding="utf-8") as log:
            if stdout_file:
                append = stdout_file.endswith("+")
                path = stdout_file[:-1] if append else stdout_file
                out_fh = open(path, "ab" if append else "wb")
            else:
                out_fh = log
            try:
                # start_new_session: own process group, so Cancel stops children too.
                run.proc = subprocess.Popen(argv, stdout=out_fh, stderr=log, stdin=subprocess.DEVNULL,
                                            cwd=str(run.out), env=env, start_new_session=True)
                return run.proc.wait()
            finally:
                if out_fh is not log:
                    out_fh.close()
                run.proc = None

    def cancel(self, run_id: str) -> bool:
        run = self.runs.get(run_id)
        if not run or run.status not in ("queued", "running"):
            return False
        run.cancel_requested = True
        if run.proc and run.proc.poll() is None:
            try:
                os.killpg(run.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        return True


# ========================================================================================
# Playbooks
# ========================================================================================
def load_playbooks(path: Path) -> list[dict]:
    """Load and validate playbooks.json. Anything malformed is rejected at start-up."""
    data = json.loads(path.read_text())
    seen, books = set(), []
    for pb in data["playbooks"]:
        for key in ("id", "name", "steps"):
            if key not in pb:
                raise SystemExit(f"playbook missing '{key}': {pb}")
        if pb["id"] in seen:
            raise SystemExit(f"duplicate playbook id: {pb['id']}")
        seen.add(pb["id"])
        for step in pb["steps"]:
            if step.get("type") not in STEP_TYPES:
                raise SystemExit(f"playbook {pb['id']}: unknown step type {step.get('type')!r} "
                                 f"(allowed: {', '.join(sorted(STEP_TYPES))})")
            if step["type"] == "yara":
                rule_files(step.get("rules"))   # raises on unknown rule set
        books.append(pb)
    return books


# ========================================================================================
# HTTP
# ========================================================================================
class App:
    def __init__(self, port: int, roots: list[Path], runs_dir: Path, playbooks: list[dict],
                 capture: "CaptureManager | None" = None):
        self.port = port
        self.capture = capture
        self.token = secrets.token_urlsafe(24)
        self.roots = [r.resolve() for r in roots]
        self.runner = Runner(runs_dir)
        self.playbooks = {p["id"]: p for p in playbooks}
        self.allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    def inside_roots(self, p: Path) -> bool:
        rp = p.resolve()
        return any(rp == r or r in rp.parents for r in self.roots)

    def check_path(self, value: str, label: str, must_be_file: bool = False) -> str:
        p = Path(os.path.expanduser(value.strip()))
        if not p.is_absolute():
            raise StepError(f"{label}: use an absolute path ({value})")
        if not p.exists():
            raise StepError(f"{label}: not found ({value})")
        if not self.inside_roots(p):
            raise StepError(f"{label}: outside the allowed folders ({value}). Start the server "
                            f"with --root to allow it.")
        if must_be_file and not p.is_file():
            raise StepError(f"{label}: must be a file ({value})")
        return str(p.resolve())

    def clean_inputs(self, raw: dict) -> dict:
        """Validate what the browser sent. Only known keys survive."""
        out: dict = {}
        if raw.get("capture"):
            out["capture"] = self.check_path(raw["capture"], "capture", must_be_file=True)
        if raw.get("keylog"):
            out["keylog"] = self.check_path(raw["keylog"], "keylog", must_be_file=True)
        apps = [a for a in (raw.get("apps") or []) if str(a).strip()]
        out["apps"] = [self.check_path(a, "app path") for a in apps]
        if raw.get("pid"):
            if not str(raw["pid"]).isdigit():
                raise StepError("pid must be a number")
            out["pid"] = int(raw["pid"])
        hashes = [h.strip().lower() for h in (raw.get("hashes") or []) if h.strip()]
        for h in hashes:
            if len(h) not in (32, 40, 64) or any(c not in "0123456789abcdef" for c in h):
                raise StepError(f"not an MD5/SHA-1/SHA-256: {h}")
        out["hashes"] = hashes
        return out


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "RE Toolkit"
        sys_version = ""

        def log_message(self, fmt, *args):  # quieter console: method, path, status only
            sys.stderr.write(f"{self.command} {urlsplit(self.path).path} {args[1] if len(args) > 1 else ''}\n")

        # ---- guards ---------------------------------------------------------------------
        def _host_ok(self) -> bool:
            return self.headers.get("Host", "") in app.allowed_hosts

        def _token_ok(self, query: dict) -> bool:
            sent = self.headers.get("X-RE-Toolkit-Token") or (query.get("token") or [""])[0]
            return hmac.compare_digest(sent.encode(), app.token.encode())

        def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; img-src 'self' data:; style-src 'self'; "
                             "script-src 'self'; frame-ancestors 'none'; "
                             # 'self' plus loopback: the optional Windows launcher
                             # (windows/launcher.ps1) listens on the PC's own 127.0.0.1.
                             "connect-src 'self' http://127.0.0.1:* http://localhost:*")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, obj) -> None:
            self._send(status, json.dumps(obj).encode(), "application/json")

        def _error(self, status: int, msg: str) -> None:
            self._json(status, {"error": msg})

        # ---- GET ------------------------------------------------------------------------
        def do_GET(self):
            if not self._host_ok():
                return self._error(HTTPStatus.FORBIDDEN, "bad Host header")
            parts = urlsplit(self.path)
            query = parse_qs(parts.query)
            path = parts.path

            if path in ("/", "/index.html"):
                if not self._token_ok(query):
                    return self._send(HTTPStatus.FORBIDDEN, b"Open the URL the server printed (it has ?token=...).\n",
                                      "text/plain; charset=utf-8")
                return self._static("index.html")
            if path.startswith("/static/"):
                return self._static(path[len("/static/"):])

            if not path.startswith("/api/"):
                return self._error(HTTPStatus.NOT_FOUND, "not found")
            if not self._token_ok(query):
                return self._error(HTTPStatus.UNAUTHORIZED, "missing or wrong token")

            if path == "/api/status":
                return self._json(200, {
                    "tools": {t: bool(shutil.which(t)) for t in
                              ("tshark", "editcap", "rea", "graphify", "yara", "codex", "ecapture", "tcpdump", "7z",
                               "unsquashfs", "rpm2cpio")},
                    "vt_key": bool(os.environ.get("VT_API_KEY")),
                    "llm": llm_status(),
                    "roots": [str(r) for r in app.roots],
                    "rules": sorted(p.stem for p in RULES.glob("*.yar")),
                })
            if path == "/api/playbooks":
                return self._json(200, list(app.playbooks.values()))
            if path == "/api/runs":
                runs = sorted(app.runner.runs.values(), key=lambda r: r.started, reverse=True)
                return self._json(200, [r.to_json() for r in runs])
            if path == "/api/browse":
                return self._browse(query)
            if path == "/api/cases":
                return self._json(200, find_cases(app.roots))
            if path == "/api/capture":
                if not app.capture:
                    return self._error(HTTPStatus.NOT_FOUND, "capture is off (--no-capture)")
                return self._json(200, app.capture.status())
            if path.startswith("/api/runs/"):
                return self._run_get(path, query)
            return self._error(HTTPStatus.NOT_FOUND, "not found")

        def _static(self, name: str):
            target = (STATIC / name).resolve()
            if STATIC.resolve() not in target.parents or not target.is_file():
                return self._error(HTTPStatus.NOT_FOUND, "not found")
            ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype in ("application/javascript",):
                ctype += "; charset=utf-8"
            self._send(200, target.read_bytes(), ctype)

        def _browse(self, query: dict):
            """List a folder inside the allowed roots, for the path picker."""
            raw = (query.get("path") or [str(app.roots[0])])[0]
            p = Path(os.path.expanduser(raw))
            if not p.is_absolute() or not p.exists() or not app.inside_roots(p):
                return self._error(HTTPStatus.BAD_REQUEST, "path must be an existing folder inside the allowed roots")
            if p.is_file():
                p = p.parent
            entries = []
            try:
                for child in sorted(p.iterdir(), key=lambda c: (not c.is_dir(), c.name.lower()))[:500]:
                    if child.name.startswith(".") and child.name not in (".", ".."):
                        continue
                    try:
                        size = child.stat().st_size if child.is_file() else None
                    except OSError:
                        size = None
                    entries.append({"name": child.name, "path": str(child), "dir": child.is_dir(), "size": size})
            except PermissionError:
                return self._error(HTTPStatus.FORBIDDEN, "permission denied")
            parent = str(p.parent) if app.inside_roots(p.parent) and p.parent != p else None
            return self._json(200, {"path": str(p), "parent": parent, "entries": entries,
                                    "roots": [str(r) for r in app.roots]})

        def _run_get(self, path: str, query: dict):
            parts = path.split("/")   # ['', 'api', 'runs', ID, (log|files|file)]
            if len(parts) < 5:
                return self._error(HTTPStatus.NOT_FOUND, "not found")
            run = app.runner.runs.get(parts[3])
            if not run:
                return self._error(HTTPStatus.NOT_FOUND, "no such run")
            what = parts[4]
            if what == "log":
                offset = int((query.get("offset") or ["0"])[0] or 0)
                data = run.log_path.read_bytes() if run.log_path.exists() else b""
                return self._json(200, {"text": data[offset:].decode("utf-8", "replace"),
                                        "offset": len(data), "run": run.to_json()})
            if what == "files":
                files = []
                for p in sorted(run.out.rglob("*")):
                    rel = p.relative_to(run.out)
                    # Hide the bulk folders (extracted app, graph copies) except the
                    # unpack manifest, which the UI shows.
                    if not p.is_file():
                        continue
                    if rel.parts[0] == "unpacked" and rel.as_posix() != "unpacked/unpack-manifest.json":
                        continue
                    # Web trace runs: trace.sh's output sits in trace/ (its own unpacked/
                    # copy hidden the same way), and the site's code in assets/ is listed
                    # by assets-index.json instead of file by file.
                    if rel.parts[:2] == ("trace", "unpacked") and rel.as_posix() != "trace/unpacked/unpack-manifest.json":
                        continue
                    if rel.parts[0] == "assets" and len(rel.parts) > 1:
                        continue
                    if rel.parts[0].startswith("graph-") and len(rel.parts) > 1:
                        continue
                    files.append({"name": rel.as_posix(), "size": p.stat().st_size})
                return self._json(200, files)
            if what == "file":
                rel = (query.get("name") or [""])[0]
                target = (run.out / rel).resolve()
                if run.out.resolve() not in target.parents or not target.is_file():
                    return self._error(HTTPStatus.NOT_FOUND, "no such file")
                data = target.read_bytes()[:MAX_VIEW_BYTES]
                # Always text/plain: the UI renders it. Never served as HTML, so a hostile
                # string from a capture can't run script in the dashboard.
                return self._send(200, data, "text/plain; charset=utf-8")
            return self._error(HTTPStatus.NOT_FOUND, "not found")

        # ---- POST -----------------------------------------------------------------------
        def do_POST(self):
            if not self._host_ok():
                return self._error(HTTPStatus.FORBIDDEN, "bad Host header")
            parts = urlsplit(self.path)
            if not self._token_ok({}):   # header only for POST: never trust a token in a URL here
                return self._error(HTTPStatus.UNAUTHORIZED, "missing or wrong token")
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "send application/json")
            length = int(self.headers.get("Content-Length") or 0)
            if length > 64 * 1024:
                return self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request too large")
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._error(HTTPStatus.BAD_REQUEST, "invalid JSON")

            if parts.path == "/api/run":
                pb = app.playbooks.get(body.get("playbook"))
                if not pb:
                    return self._error(HTTPStatus.BAD_REQUEST, "unknown playbook")
                try:
                    inputs = app.clean_inputs(body.get("inputs") or {})
                    # Check every step's requirements before starting anything.
                    probe = Run("probe", pb, inputs, Path("/nonexistent"))
                    for step in pb["steps"]:
                        if not step.get("optional"):
                            _precheck(step, probe)
                    run = app.runner.start(pb, inputs)
                except StepError as err:
                    return self._error(HTTPStatus.BAD_REQUEST, str(err))
                return self._json(200, run.to_json())
            if parts.path in ("/api/capture/start", "/api/capture/stop"):
                if not app.capture:
                    return self._error(HTTPStatus.NOT_FOUND, "capture is off (--no-capture)")
                try:
                    if parts.path.endswith("start"):
                        return self._json(200, app.capture.start(body.get("name")))
                    return self._json(200, app.capture.stop())
                except StepError as err:
                    return self._error(HTTPStatus.CONFLICT, str(err))
            if parts.path.startswith("/api/runs/") and parts.path.endswith("/cancel"):
                ok = app.runner.cancel(parts.path.split("/")[3])
                return self._json(200 if ok else 409, {"cancelled": ok})
            return self._error(HTTPStatus.NOT_FOUND, "not found")

    return Handler


def _precheck(step: dict, run: Run) -> None:
    """Fail fast on missing inputs, without creating files or running anything."""
    t = step["type"]
    if t in ("requests", "rea") and not run.inputs.get("capture"):
        raise StepError(f"'{step.get('label') or t}' needs a capture file")
    if t == "web_trace" and not run.inputs.get("capture"):
        raise StepError("this playbook needs the case's upstream.pcap as the capture")
    if t == "trace" and not (run.inputs.get("capture") and run.inputs.get("apps")):
        raise StepError("this playbook needs a capture file and at least one app path")
    if t in ("unpack", "match", "yara", "graphify") and not run.inputs.get("apps"):
        raise StepError(f"'{step.get('label') or t}' needs at least one app path")
    if t == "vt" and step.get("live") and not os.environ.get("VT_API_KEY"):
        raise StepError("live VirusTotal needs VT_API_KEY in the dashboard's environment")
    if t == "llm" and not step.get("dry_run"):
        st = llm_status()
        if not st["model"]:
            raise StepError("model review: set RE_TOOLKIT_LLM_MODEL (and RE_TOOLKIT_LLM_PROVIDER / RE_TOOLKIT_LLM_BASE_URL) "
                            "in the dashboard's environment and restart it")
        if not st["local"] and not st["allow_remote"]:
            raise StepError(f"model review: {st['base_url']} is not local; start the server with "
                            "--allow-remote-llm to send code excerpts there")
    if t == "trace" and step.get("vt") and not os.environ.get("VT_API_KEY"):
        raise StepError("live VirusTotal needs VT_API_KEY in the dashboard's environment")


def in_container() -> bool:
    """Docker writes /.dockerenv, Podman /run/.containerenv."""
    return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


def main() -> None:
    ap = argparse.ArgumentParser(description="RE Toolkit local dashboard")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--root", action="append", default=[],
                    help="folder the dashboard may read inputs from (repeatable). "
                         "Default: the current folder and the repo")
    ap.add_argument("--runs", default=str(REPO / "runs"), help="where run outputs go (default: repo/runs)")
    ap.add_argument("--playbooks", default=str(HERE / "playbooks.json"))
    ap.add_argument("--allow-remote-llm", action="store_true",
                    help="let the model-review playbooks use a non-local endpoint (sends code excerpts to it)")
    ap.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1", "0.0.0.0"],
                    help="0.0.0.0 is accepted only inside a container (publish it as -p 127.0.0.1:PORT:PORT)")
    ap.add_argument("--capture-port", type=int, default=8080,
                    help="port for the browser-capture proxy the dashboard can start (default 8080)")
    ap.add_argument("--capture-dir",
                    help="where dashboard-started browser cases go (default: the first --root)")
    ap.add_argument("--no-capture", action="store_true", help="hide the Capture a website controls")
    ap.add_argument("--token", help=argparse.SUPPRESS)   # tests and demos pin the token
    args = ap.parse_args()
    if args.host != "127.0.0.1" and not in_container():
        ap.error("--host 0.0.0.0 is only allowed inside a container; use an SSH tunnel instead")

    roots = [Path(os.path.expanduser(r)) for r in args.root] or [Path.cwd(), REPO]
    runs_dir = Path(args.runs)
    runs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    LLM_SETTINGS["allow_remote"] = args.allow_remote_llm
    capture = None
    if not args.no_capture:
        # Default: straight into the first root (python3 dashboard/server.py --root ~/cases
        # puts a case at ~/cases/<name>), where the Browser cases panel finds it.
        cases_dir = Path(os.path.expanduser(args.capture_dir)) if args.capture_dir else roots[0]
        capture = CaptureManager(cases_dir.resolve(), args.capture_port, args.host, args.port)
    app = App(args.port, roots, runs_dir, load_playbooks(Path(args.playbooks)), capture)
    if capture and not app.inside_roots(capture.cases_dir):
        ap.error(f"--capture-dir {capture.cases_dir} must be inside a --root, so the cases can be analysed")
    if args.token:
        app.token = args.token
    httpd = ThreadingHTTPServer((args.host, args.port), make_handler(app))
    url = f"http://127.0.0.1:{args.port}/?token={app.token}"
    print(f"RE Toolkit dashboard: {url}", flush=True)
    print(f"  inputs allowed from: {', '.join(str(r.resolve()) for r in roots)}", flush=True)
    print(f"  runs saved in: {runs_dir.resolve()}", flush=True)
    print("  Ctrl-C to stop.", flush=True)
    if capture:
        print(f"  browser capture: proxy on 127.0.0.1:{args.capture_port} when started; cases in {capture.cases_dir}",
              flush=True)
    # SIGTERM (systemd, docker stop) ends the run cleanly too, so a running proxy is stopped.
    def on_term(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_term)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if capture:
            capture.shutdown()
        httpd.server_close()


if __name__ == "__main__":
    main()
