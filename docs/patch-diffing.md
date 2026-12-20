# N-day patch diffing

When a vendor ships a security update, the fix is in the diff between the old and new
build. Diffing them shows which functions changed and, usually, the exact check that was
added — the public, open-source form of the workflow Project Zero and others describe for
turning a patch into a root cause (and, for defenders, into a detection). Use it only on
software and advisories you're authorised to research.

`scripts/patchdiff.sh` drives it with **ghidriff**, a CLI diffing engine built on Ghidra
(which RE Toolkit already ships), so no IDA licence is needed. BinDiff and Diaphora are the
other well-known tools; this repo standardises on ghidriff because it's open source,
scriptable, and reuses the Ghidra install.

## Install

```bash
sudo bash scripts/setup_re.sh --yes --only ghidra,diff     # Ghidra + ghidriff
source /etc/profile.d/re-toolkit.sh                        # GHIDRA_INSTALL_DIR
```

## Get the two builds

Linux packages, automatically (installed version vs the other archive version):

```bash
bash scripts/patchdiff.sh --apt libexpat1 \
  --path "/usr/lib/x86_64-linux-gnu/libexpat.so.1*" --out diff
```

Two files you already have (any OS — PE, ELF, Mach-O):

```bash
bash scripts/patchdiff.sh --old vuln/clfs.sys --new patched/clfs.sys --out diff
```

Windows updates: expand the MSU/MSP with 7-Zip (`7z x update.msu`, then the inner `.cab`),
or pull the two builds from the Microsoft Update Catalog, and pass them as `--old/--new`.
The [winbindex](https://winbindex.m417z.com/) index helps you find a specific KB's binary.

## Read the result

`diff/patchdiff.md` ranks the modified functions by how much each change looks like a fix:
added length/size/bounds comparisons, new validation, bounds-checked APIs replacing unsafe
ones, an added length parameter, and how small and surgical the change is. The top entry is
usually the one to read first. Each entry shows the added/removed lines that scored and the
functions that call it (the reachability a PoC needs).

`diff/signature.yar` is a YARA rule that recognises the **patched** build: it uses strings
the patch added that are genuinely absent from the old binary, so a match means "patched"
and a miss means "still vulnerable" — the defensive side of the same diff. When the fix
function is unnamed and adds no new string, the tool says so rather than emitting a weak
rule; build a code-byte signature from the function in Ghidra instead.

Then open the top function to reconstruct the bug:

```bash
rea decompile diff/apt/new/root/<path> --file-offset=<new addr> --provider ghidra --json
```

## What was tested

Verified end to end on Ubuntu 26.04 (WSL2) against a real security update,
**libexpat1 2.7.4-1 → 2.7.4-1ubuntu0.5**:

- ghidriff (VersionTrackingDiff engine, Ghidra 12.2) reported 2 added and 54 modified
  functions.
- The shortlist ranked the real fix function first, listing the bounds/branch checks the
  patch adds.
- `signature.yar` matched the patched `libexpat.so.1` and did **not** match the vulnerable
  one, using strings present only in the patched build.

Not re-tested per release: BinDiff (`--engine bindiff`) needs BinDiff plus an exporter
installed; the adapter is in `scripts/patchdiff_signature.py --format bindiff`.

## Sources

- ghidriff — Ghidra binary diffing engine: <https://github.com/clearbluejar/ghidriff>
- BinDiff (Google/zynamics), open source: <https://github.com/google/bindiff>
- Diaphora (Joxean Koret): <https://github.com/joxeankoret/diaphora>
