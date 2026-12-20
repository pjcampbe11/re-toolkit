"""match_source.py: requests -> file:line in source, file@0xOFFSET in binaries, and
paths inside archives and source maps."""
import json
import sys

from conftest import FIX, REPO, require, script

sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "tests"))
import formats_builder  # noqa: E402
import match_source  # noqa: E402

TELEMETRY = {"frame": 21, "method": "POST", "host": "telemetry.demo.test", "path": "/v1/collect",
             "query_params": [], "body_keys": ["device_id", "events", "install_id"],
             "header_names": ["content-type", "x-sdk-version"], "carries_data": True}


def best(report, frame):
    r = next(x for x in report["results"] if x["request"] == f"frame {frame}")
    return r["candidates"][0]["best_hit"]["at"] if r["candidates"] else None


def test_demo_app_each_request_points_at_its_call_site(pcap_requests):
    out = script("match_source.py", pcap_requests, FIX / "demo-app", "--only-data").stdout
    report = json.loads(out)
    assert best(report, 8) == "src/remote_config.js:19"    # path: `/config?${query}`
    assert best(report, 21) == "src/telemetry.js:31"       # ':path': '/v1/collect'
    assert best(report, 43) == "src/crash.js:19"           # path: '/api/crash-reports'
    assert len(report["results"]) == 3                      # /healthz carries no data


def test_markdown_output_lists_candidates(pcap_requests):
    md = script("match_source.py", pcap_requests, FIX / "demo-app", "--only-data", "--format", "markdown").stdout
    assert "**`src/telemetry.js:31`**" in md
    assert "Searched" in md


def test_comments_and_relative_imports_are_not_hits():
    rx = match_source.needle_regex("path", "/config")
    assert rx.search("https://cfg.demo.test/config?x=1")
    assert rx.search("path: `/config?${q}`")
    assert not rx.search("require('./config')")
    assert not rx.search('from "../config"')
    assert not rx.search("x.y/configs")
    assert match_source.COMMENT_LINE.match("  // sends /config")
    assert match_source.COMMENT_LINE.match("# sends /config")


def test_field_names_match_whole_tokens_only():
    rx = match_source.needle_regex("field", "locale")
    assert rx.search("{ app_version, locale }")
    assert not rx.search("locales")
    assert not rx.search("default_locale_x")


def test_native_binaries_report_byte_offsets(tmp_path, native_bins):
    req = tmp_path / "r.jsonl"
    req.write_text(json.dumps(TELEMETRY) + "\n")
    report = json.loads(script("match_source.py", req, native_bins["c"], native_bins["go"], "--top", "5").stdout)
    cands = {c["file"]: c for c in report["results"][0]["candidates"]}
    assert set(cands) == {"beacon", "beacon-go"}
    c = cands["beacon"]
    assert c["best_hit"]["at"].startswith("beacon@0x")
    offset = int(c["best_hit"]["at"].split("@")[1], 16)
    # The offset is real: the bytes at it are the matched string.
    assert native_bins["c"].read_bytes()[offset:offset + 11] == b"/v1/collect"
    assert "telemetry.demo.test" in c["matched"]


def test_utf16_strings_in_binaries(tmp_path):
    blob = b"\x00\x01binary\x00" + "https://telemetry.demo.test/v1/collect".encode("utf-16le") + b"\x00\x00"
    (tmp_path / "res.bin").write_bytes(blob)
    req = tmp_path / "r.jsonl"
    req.write_text(json.dumps(TELEMETRY) + "\n")
    report = json.loads(script("match_source.py", req, tmp_path / "res.bin").stdout)
    assert report["results"][0]["candidates"][0]["file"] == "res.bin"


def test_every_container_format_in_memory(tmp_path):
    """Built by tests/formats_builder.py: apk, crx, jar, ipa, whl, nupkg, vsix, tarballs,
    deb, gz/bz2/xz, three-deep nesting, asar, source maps (file and inline)."""
    require("gcc")
    expected = formats_builder.build(tmp_path / "fmt")
    report = match_source.match([TELEMETRY], [str(tmp_path / "fmt")], top=100)
    files = {c["file"] for c in report["results"][0]["candidates"]}
    missing = {k: v for k, v in expected.items() if v not in files}
    assert not missing, missing
    assert {"path": "bundle.7z", "reason": ".7z needs an external extractor (7z x, or the platform tool)"} \
        in report["not_opened"]


def test_source_map_hit_lands_on_the_original_line(tmp_path):
    report = match_source.match([TELEMETRY], [str(FIX / "formats" / "bundle.js.map")], top=10)
    ats = [c["best_hit"]["at"] for c in report["results"][0]["candidates"]]
    assert any(a.startswith("bundle.js.map.unpacked/") and a.endswith("telemetry.js:31") for a in ats), ats


def test_source_maps_still_expand_with_no_expand():
    """trace.sh uses --no-expand after unpack.py; source maps (file and inline) must still
    resolve to the original lines."""
    report = match_source.match([TELEMETRY], [str(FIX / "formats")], top=20, containers=False)
    files = {c["file"] for c in report["results"][0]["candidates"]}
    assert "bundle.js.map.unpacked/../app/src/telemetry.js" in files
    assert "inline.js.unpacked/(inline map).unpacked/../app/src/telemetry.js" in files


def test_no_expand_on_an_unpacked_folder(tmp_path):
    """After unpack.py, --no-expand must not open the archives again (no duplicate hits)."""
    require("7z", "unsquashfs", "rpm2cpio", "zstd")
    out = tmp_path / "u"
    script("unpack.py", FIX / "archives" / "sample.apk", "--out", out, "--quiet")
    req = tmp_path / "r.jsonl"
    req.write_text(json.dumps({"frame": 1, "method": "GET", "host": "beacon.archive.test", "path": "/v2/ping",
                               "query_params": [], "body_keys": [], "header_names": [],
                               "carries_data": True}) + "\n")
    report = json.loads(script("match_source.py", req, out, "--no-expand", "--top", "20").stdout)
    files = [c["file"] for c in report["results"][0]["candidates"]]
    assert "sample.apk.unpacked/lib/inner.jar.unpacked/com/example/payload.js" in files
    assert report["containers_opened"] == 0


def test_bomb_and_size_limits_are_reported(tmp_path):
    req = tmp_path / "r.jsonl"
    req.write_text(json.dumps(TELEMETRY) + "\n")
    report = json.loads(script("match_source.py", req, FIX / "archives" / "hostile" / "bomb.zip").stdout)
    assert report["skipped"], "a 128 MiB member must be skipped, not read"


def test_missing_root_is_a_clear_error(pcap_requests):
    proc = script("match_source.py", pcap_requests, "/nonexistent/app", check=False)
    assert proc.returncode != 0 and "not found" in proc.stderr
