"""fuzz_harness.py: generates a buildable libFuzzer/AFL++ harness and a seed corpus."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GEN = ROOT / "scripts" / "fuzz_harness.py"


def test_generates_a_compilable_harness(tmp_path):
    out = tmp_path / "fuzz"
    r = subprocess.run([sys.executable, str(GEN), "--target", "parse_response",
                        "--header", str(tmp_path / "proto.h"), "--source", str(tmp_path / "target.c"),
                        "--out", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    for name in ("harness.c", "build.sh", "run.sh", "README.md"):
        assert (out / name).exists()
    assert (out / "build.sh").stat().st_mode & 0o111            # executable
    seeds = list((out / "seeds").iterdir())
    assert seeds                                                 # a starting corpus exists
    # The harness is valid C: compile the standalone replay build against a stub target.
    (tmp_path / "proto.h").write_text("#include <stddef.h>\nint parse_response(const char*, size_t);\n")
    (tmp_path / "target.c").write_text("#include <stddef.h>\nint parse_response(const char*b,size_t n){return n&&b?b[0]:0;}\n")
    cc = "clang" if __import__("shutil").which("clang") else "cc"
    exe = tmp_path / "replay"
    r = subprocess.run([cc, "-DRE_TOOLKIT_STANDALONE", str(out / "harness.c"), str(tmp_path / "target.c"),
                        "-I", str(tmp_path), "-o", str(exe)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    seed = tmp_path / "s"
    seed.write_text("hello")
    assert subprocess.run([str(exe), str(seed)]).returncode == 0


def test_seeds_from_a_trace(tmp_path):
    trace = tmp_path / "trace"
    trace.mkdir()
    (trace / "requests.jsonl").write_text('{"path":"/v1/collect","body_keys":["device_id","events"]}\n')
    out = tmp_path / "fuzz"
    subprocess.run([sys.executable, str(GEN), "--target", "p", "--header", "h.h", "--trace", str(trace),
                    "--out", str(out)], check=True, capture_output=True)
    corpus = "\n".join(f.read_text() for f in (out / "seeds").iterdir())
    assert "/v1/collect" in corpus and "device_id" in corpus    # shape, not values


def test_rejects_bad_target(tmp_path):
    r = subprocess.run([sys.executable, str(GEN), "--target", "nope; rm -rf", "--out", str(tmp_path / "f")],
                       capture_output=True, text=True)
    assert r.returncode != 0 and "C identifier" in r.stderr
