# deploy/Dockerfile - RE Toolkit for analysis in a container.
#
# A container can't load eBPF programs into the host kernel safely, so this image is the
# "analysis" profile: everything that works on files (pcapng/HAR, apps and packages,
# YARA, capa, Ghidra headless, REA, graphify, Volatility 3, symbols, MITRE mapping, the
# dashboard). Capture on the host (or a VM) and mount the files in.
#
# Build (from the repo root):  docker build -f deploy/Dockerfile -t RE Toolkit .
# Run:   docker run --rm -it -v "$PWD/work:/work" RE Toolkit
#        docker run --rm -v "$PWD/work:/work" RE Toolkit \
#          bash scripts/trace.sh --pcap /work/capture.pcapng --app /work/app --out /work/trace
# Dashboard: docker run --rm -p 127.0.0.1:8765:8765 -v "$PWD/work:/work" RE Toolkit \
#          python3 dashboard/server.py --host 0.0.0.0 --root /work
FROM ubuntu:26.04
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
COPY . /opt/re-toolkit
WORKDIR /opt/re-toolkit
RUN bash scripts/bootstrap.sh --yes --profile analysis \
 && apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/*
# Login-shell environment (GHIDRA_INSTALL_DIR, DEBUGINFOD_URLS, _NT_SYMBOL_PATH) for
# non-interactive `docker run ... bash -c` too.
ENV BASH_ENV=/etc/profile.d/re-toolkit.sh
CMD ["bash", "-l"]
