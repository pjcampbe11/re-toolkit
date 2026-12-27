#!/usr/bin/env bash
# scripts/trace.sh - capture file + app folder in, one report out.
#
# Runs the deterministic half of the workflow end to end, with no AI model involved:
#   0. unpack.py               open APK/IPA/JAR/deb/rpm/asar/AppImage... -> unpacked/
#   1. requests_from_pcap.py   what left, where it went, which fields   -> requests.jsonl
#   2. REA                     second, independent read of the capture -> rea_pcap.json
#                              (inspect-pcap-capture; inspect-web-network-capture -> rea_har.json for HAR)
#   3. match_source.py         which file:line / binary offset built it -> matches.md/json
#   4. yara_from_requests.py   a hunting rule from this traffic         -> hunt.yar
#   5. yara                    starter rules + hunt.yar over the app    -> yara.txt
#   6. vt_enrich.py            VirusTotal lookups (only with --vt)      -> vt.json
#                              otherwise a dry-run plan                 -> vt_plan.json
#   7. capa (only with --capa) what the binaries can do, ATT&CK-mapped -> capa/*.json
#   8. mitre_map.py            ATT&CK + ATLAS mapping, Navigator layer  -> mitre.md, attack-*.json
#      export_maltego.py       destinations for Maltego's table import -> maltego.csv
#   9. build_report.py         everything joined per request            -> report.md
# Then hand report.md to Codex (prompts/codex-trace.md) to confirm the call paths.
#
# Usage:
#   bash scripts/trace.sh --pcap capture.pcapng --app ./app-src
#   bash scripts/trace.sh --pcap cap.pcapng --app ./src --app ./extracted-binaries --out trace --vt
#   bash scripts/trace.sh --pcap cap.pcap --keylog keys.log --app ./src
# Options:
#   --pcap FILE      capture: ecapture pcapng (keys embedded), any pcap + --keylog, or a .har
#   --app DIR|FILE   app source or binaries to search; repeat for several
#   --keylog FILE    NSS keylog, if the keys aren't embedded in the capture
#   --out DIR        output folder (default: trace-<UTC timestamp>)
#   --vt             really query VirusTotal (needs VT_API_KEY); default is a dry run
#   --no-rea         skip the REA cross-check
#   --all            include requests that carry no data in matching and the hunt rule
#   --no-unpack      search the --app paths as they are, without opening archives
#   --llm            have a model review the candidates (scripts/llm_review.py), using
#                    RE_TOOLKIT_LLM_PROVIDER / RE_TOOLKIT_LLM_MODEL / RE_TOOLKIT_LLM_BASE_URL. Local
#                    endpoints only, unless --llm-allow-remote is also given
#   --llm-allow-remote   allow a non-local model endpoint (sends code excerpts to it)
#   --capa           run Mandiant capa on the app's binaries (slow: about a minute or two
#                    per binary); binaries that match_source.py tied to a request go first
#   --capa-max N     at most N binaries for capa (default 5)
#   --mobile         also map to ATT&CK Mobile (Android/iOS apps)
#   --page-only      browser captures: keep only requests a web page sent (Sec-Fetch /
#                    Referer / Origin say so), not the browser's own background traffic

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
PCAP=""; KEYLOG=""; OUT=""; VT=0; REA=1; UNPACK=1; LLM=0; LLM_REMOTE=(); ONLY_DATA=(--only-data)
CAPA=0; CAPA_MAX=5; MOBILE=(); PAGEARGS=()
APPS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pcap)   PCAP="$2"; shift 2 ;;
    --app)    APPS+=("$2"); shift 2 ;;
    --keylog) KEYLOG="$2"; shift 2 ;;
    --out)    OUT="$2"; shift 2 ;;
    --vt)     VT=1; shift ;;
    --no-rea) REA=0; shift ;;
    --all)    ONLY_DATA=(); shift ;;
    --no-unpack) UNPACK=0; shift ;;
    --llm)    LLM=1; shift ;;
    --llm-allow-remote) LLM_REMOTE=(--allow-remote); shift ;;
    --capa)   CAPA=1; shift ;;
    --capa-max) CAPA_MAX="$2"; shift 2 ;;
    --mobile) MOBILE=(--mobile); shift ;;
    --page-only) PAGEARGS=(--initiator page); shift ;;
    -h|--help) sed -n '2,47p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
done
[[ -n "$PCAP" && -f "$PCAP" ]] || { echo "--pcap FILE is required (and must exist)" >&2; exit 1; }
[[ ${#APPS[@]} -gt 0 ]] || { echo "--app DIR is required (the code to search)" >&2; exit 1; }
for a in "${APPS[@]}"; do [[ -e "$a" ]] || { echo "--app $a does not exist" >&2; exit 1; }; done

OUT="${OUT:-trace-$(date -u +%Y%m%dT%H%M%SZ)}"
umask 077   # the outputs describe what the app sent; keep them private
mkdir -p "$OUT"
KEYARGS=()
[[ -n "$KEYLOG" ]] && KEYARGS=(--keylog "$KEYLOG")

# Print a one-line summary of a JSON result. Kept in one heredoc so quoting stays simple.
summarize() {
  python3 - "$1" "$2" <<'PY'
import json, sys
kind, path = sys.argv[1], sys.argv[2]
d = json.load(open(path))
if kind == "har":
    n = d["normalized_result"]
    print(f"  REA: {n.get('total_records')} HAR records (validated against the HAR 1.2 schema)")
elif kind == "pcap":
    n = d["normalized_result"]
    print(f"  REA: {n.get('http_request_uri_count')} request URIs, "
          f"{n.get('tls_sni_count')} TLS server names, coverage {n.get('coverage')}")
elif kind == "opened":
    print(len(d["opened"]))
elif kind == "vt":
    print(f"  {len(d['results'])} indicators, {d['api_requests_used']} API requests used, nothing uploaded")
elif kind == "vtplan":
    print(f"  dry run: would use {d['requests_needed']} API requests; {len(d['not_sent'])} "
          "reserved/internal indicators never sent. Add --vt to run it.")
PY
}

step() { printf '\n\033[1m[%s] %s\033[0m\n' "$1" "$2"; }

# HAR (JSON) or packet capture? Same test requests_from_pcap.py uses.
IS_HAR=0
head -c 4096 "$PCAP" | tr -d ' \n\r\t' | grep -q '^{.*"log"' && IS_HAR=1

step 0 "Unpack: opening packages and archives in the app inputs"
SEARCH=("${APPS[@]}")
EXPAND=()   # match_source.py opens archives itself unless unpack.py already did
if [[ $UNPACK -eq 1 ]]; then
  python3 "$HERE/unpack.py" "${APPS[@]}" --out "$OUT/unpacked" --quiet
  opened="$(summarize opened "$OUT/unpacked/unpack-manifest.json")"
  if [[ "$opened" -gt 0 ]]; then
    SEARCH=("$OUT/unpacked")
    EXPAND=(--no-expand)
    echo "  $opened container(s) opened into $OUT/unpacked (see unpack-manifest.json)"
  else
    echo "  no containers found; searching the inputs as they are"
    rm -rf "$OUT/unpacked"
  fi
else
  echo "  skipped (--no-unpack)"
fi

step 1 "What left: decrypting and listing HTTP requests"
python3 "$HERE/requests_from_pcap.py" "$PCAP" "${KEYARGS[@]}" "${PAGEARGS[@]}" > "$OUT/requests.jsonl"
python3 "$HERE/requests_from_pcap.py" "$PCAP" "${KEYARGS[@]}" "${PAGEARGS[@]}" --summary | tee "$OUT/requests.txt"

step 2 "Cross-check: REA reads the same capture independently"
if [[ $REA -eq 1 ]] && command -v rea >/dev/null; then
  if [[ $IS_HAR -eq 1 ]]; then
    if rea inspect-web-network-capture "$(realpath "$PCAP")" har --json > "$OUT/rea_har.json" 2> "$OUT/rea_har.err"; then
      summarize har "$OUT/rea_har.json"
    else
      echo "REA rejected the HAR (see $OUT/rea_har.json): often a non-standard export. The toolkit's own parser still ran."
      mv "$OUT/rea_har.json" "$OUT/rea_har.error.json" 2>/dev/null || true
    fi
  elif [[ -n "$KEYLOG" ]]; then
    echo "skipped: REA's capture summary reads embedded keys only (use an ecapture pcapng, or editcap --inject-secrets)"
  # REA wants absolute paths in MCP calls; the CLI resolves relative ones, but be explicit.
  elif rea inspect-pcap-capture "$(realpath "$PCAP")" --json > "$OUT/rea_pcap.json" 2> "$OUT/rea_pcap.err"; then
    summarize pcap "$OUT/rea_pcap.json"
  else
    echo "REA failed (see $OUT/rea_pcap.err); continuing without the cross-check"
    rm -f "$OUT/rea_pcap.json"
  fi
else
  echo "skipped (rea not installed, or --no-rea)"
fi

step 3 "Which code: matching requests to file:line and binary offsets"
if python3 "$HERE/match_source.py" "$OUT/requests.jsonl" "${SEARCH[@]}" "${ONLY_DATA[@]}" "${EXPAND[@]}" > "$OUT/matches.json"; then
  python3 "$HERE/match_source.py" "$OUT/requests.jsonl" "${SEARCH[@]}" "${ONLY_DATA[@]}" "${EXPAND[@]}" --format markdown > "$OUT/matches.md"
  python3 - "$OUT/matches.json" <<'PY'
import json, sys
for r in json.load(open(sys.argv[1]))["results"]:
    c = r["candidates"][0] if r["candidates"] else None
    target = c["best_hit"]["at"] if c else "(no candidate)"
    print(f"  {r['request']:>10}  {r['summary'][:44]:44}  ->  {target}")
PY
else
  echo "no data-carrying requests to match"
  echo '{"results": [], "skipped_large_files": []}' > "$OUT/matches.json"
fi

step 4 "Hunt rule: YARA rule built from this traffic"
if python3 "$HERE/yara_from_requests.py" "$OUT/requests.jsonl" "${ONLY_DATA[@]}" > "$OUT/hunt.yar"; then
  grep -c '^rule ' "$OUT/hunt.yar" | xargs -I{} echo "  {} rule(s) in $OUT/hunt.yar"
else
  echo "no hosts to build rules from"; : > "$OUT/hunt.yar"
fi

step 5 "YARA: starter rules + hunt rule over the app"
YARA_BIN=""
command -v yara >/dev/null && YARA_BIN=yara
if [[ -n "$YARA_BIN" ]]; then
  RULES=("$ROOT"/rules/yara/*.yar)
  [[ -s "$OUT/hunt.yar" ]] && RULES+=("$OUT/hunt.yar")
  : > "$OUT/yara.txt"
  for a in "${SEARCH[@]}"; do
    # -r recurse, -w no warnings; output is "RULE PATH" per line.
    "$YARA_BIN" -w -r "${RULES[@]}" "$a" >> "$OUT/yara.txt" 2>/dev/null || true
  done
  sort -u -o "$OUT/yara.txt" "$OUT/yara.txt"
  sed 's/^/  /' "$OUT/yara.txt"
  [[ -s "$OUT/yara.txt" ]] || echo "  no hits"
else
  echo "skipped (yara not installed). REA can run the same rules: rea inspect-yara-matches FILE --rule-paths rules/yara/*.yar"
fi

step 6 "VirusTotal"
if [[ $VT -eq 1 ]]; then
  python3 "$HERE/vt_enrich.py" --requests "$OUT/requests.jsonl" --files "${SEARCH[@]}" --binaries-only > "$OUT/vt.json"
  python3 - "$OUT/vt.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("  %d indicators, %d API requests used, nothing uploaded" % (len(d["results"]), d["api_requests_used"]))
PY
else
  python3 "$HERE/vt_enrich.py" --requests "$OUT/requests.jsonl" --files "${SEARCH[@]}" --binaries-only --dry-run > "$OUT/vt_plan.json"
  python3 - "$OUT/vt_plan.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("  dry run: would use %d API requests; %d reserved/internal indicators never sent. Add --vt to run it."
      % (d["requests_needed"], len(d["not_sent"])))
PY
fi

N=7
if [[ $CAPA -eq 1 ]]; then
  step $N "capa: capabilities of the app's binaries (ATT&CK / MBC mapped)"
  N=$((N + 1))
  if command -v capa >/dev/null; then
    # Request-linked binaries (binary@0x... hits in matches.json) go first.
    python3 "$HERE/capa_batch.py" "${SEARCH[@]}" --out "$OUT/capa" --max "$CAPA_MAX" --matches "$OUT/matches.json" \
      || echo "  capa could not analyze any of the binaries"
  else
    echo "  skipped: capa not installed (sudo bash scripts/setup_re.sh --yes --only capa)"
  fi
fi

step $N "MITRE ATT&CK / ATLAS mapping and Maltego export"
N=$((N + 1))
python3 "$HERE/mitre_map.py" "$OUT" "${MOBILE[@]}"
python3 "$HERE/export_maltego.py" "$OUT"

if [[ $LLM -eq 1 ]]; then
  step $N "Model review (opinion): ${RE_TOOLKIT_LLM_PROVIDER:-ollama} ${RE_TOOLKIT_LLM_MODEL:-?}"
  N=$((N + 1))
  LLM_APPS=()
  for a in "${APPS[@]}"; do LLM_APPS+=(--app "$a"); done
  python3 "$HERE/llm_review.py" "$OUT" "${LLM_APPS[@]}" "${LLM_REMOTE[@]}" \
    || echo "  model review failed (see above); the report is built without it"
  # Re-map so the model review's ATLAS entries are included.
  python3 "$HERE/mitre_map.py" "$OUT" "${MOBILE[@]}" > /dev/null
fi

step $N "Report"
python3 "$HERE/build_report.py" "$OUT" > "$OUT/report.md"
echo "  $OUT/report.md"
echo
echo "Next: in Codex, paste prompts/codex-trace.md and point it at $OUT/report.md"
