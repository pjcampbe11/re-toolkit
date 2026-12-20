# Memory analysis

`scripts/memory.sh` adds live-process and full-image memory analysis, so you can catch
what a program sent even when its TLS stack can't be hooked (static, custom or unusual
TLS): the plaintext still passes through memory. Scan and dump need root (or ptrace rights
over the target).

## Live process

```bash
sudo bash scripts/memory.sh scan --pid 1234 --trace trace   # YARA (repo rules + the capture's hunt rule) on process memory
sudo bash scripts/memory.sh dump --pid 1234 --out mem       # gcore core file, mode 600 (holds keys/tokens)
bash scripts/memory.sh hunt mem/core.1234 --trace trace     # where the captured hosts/paths/fields live
```

`hunt` reports each captured host, path, header name and body field name it finds in the
core, by virtual address and region — the mapped file it belongs to, or `anonymous` (heap,
stacks, mmap'd buffers, where request bodies and keys sit). A host in a library's read-only
data means "this library knows the endpoint"; the same host in anonymous memory means "a
request was built here". `--preview N` adds bytes of context (may include tokens; off by
default).

## Full memory image (Volatility 3)

From a VM snapshot, LiME, AVML, winpmem or DumpIt:

```bash
bash scripts/memory.sh vol image.raw --os windows --out vol --trace trace
bash scripts/memory.sh vol image.raw --os linux --symbols syms --out vol --trace trace
```

It runs Volatility 3's process list, command lines and network plugins, then
`scripts/vol_net.py` joins connections to processes and flags any whose remote IP is a
destination in your capture (`--trace`) — tying a process to a captured request.

- **Windows images**: Volatility fetches kernel symbols from Microsoft's symbol server
  itself; no extra setup.
- **Linux images**: you need an ISF (symbol table) for that exact kernel. Build one with
  dwarf2json (installed by `setup_re.sh --only memory`):

  ```bash
  # on a matching system, with the kernel's debug symbols (ddebs.ubuntu.com):
  dwarf2json linux --elf /usr/lib/debug/boot/vmlinux-$(uname -r) \
    --system-map /boot/System.map-$(uname -r) | xz -T0 > syms/linux/ubuntu-$(uname -r).json.xz
  ```

## What was tested

- Live scan/dump/hunt: verified against a real process holding an HTTP request in memory
  (test suite, `tests/test_memory.py`), on Ubuntu 24.04 and 26.04.
- `vol_net.py`: tested on Volatility 3 JSON in the renderer's real shape.
- Volatility 3 end to end on a real Linux image was exercised by booting an Ubuntu guest
  under QEMU/KVM, dumping its memory, and building the ISF with dwarf2json; the pipeline
  runs the plugins and writes the connection/process map.

## Sources

- Volatility 3: <https://github.com/volatilityfoundation/volatility3>
- dwarf2json: <https://github.com/volatilityfoundation/dwarf2json>
- Sysinternals Sysmon (for the process→destination side): see docs/integrations.md
