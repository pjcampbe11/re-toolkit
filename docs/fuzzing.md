# Fuzzing a located parser

Once the pipeline points you at the code that parses a response (the most bug-rich target),
`scripts/fuzz_harness.py` scaffolds a coverage-guided harness around it, so you go from
`src/proto.c:parse_response` to a running AFL++/libFuzzer campaign quickly.

```bash
python3 scripts/fuzz_harness.py --target parse_response \
  --header proto.h --source src/proto.c --trace trace --out fuzz
```

It writes `harness.c` (compiles for both libFuzzer and AFL++), `build.sh` (ASan+UBSan),
`run.sh`, a `seeds/` corpus (seeded from the trace's request/response shapes when `--trace`
is given), and a `README.md`. Fix the two TODOs it marks — the call to your function (match
its real signature) and the source file(s) in `build.sh` — then:

```bash
bash fuzz/build.sh                 # libFuzzer + AFL++ (if afl-clang-fast is present)
bash fuzz/run.sh                   # libFuzzer
bash fuzz/run.sh afl               # AFL++, one core per CPU
```

Crash triage: replay a crash with the standalone build (`-DRE_TOOLKIT_STANDALONE`) to get the
ASan report, `afl-tmin` to minimise, and an llvm-cov build to see what you reached. AFL++
and clang/libFuzzer are installed by `scripts/setup_re.sh --only base`.

Fuzz only code you are authorised to test.

## Sources
- AFL++: <https://github.com/AFLplusplus/AFLplusplus>
- libFuzzer: <https://llvm.org/docs/LibFuzzer.html>
