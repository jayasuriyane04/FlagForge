# Minimal, locked-down image for running untrusted CTF binaries/scripts.
# Build:  docker build -t flagforge/sandbox:latest -f sandbox/Dockerfile .
#
# The image is intentionally small and contains only analysis tooling. It is
# always run by FlagForge with: --network none --cap-drop ALL
# --security-opt no-new-privileges --read-only --memory/--cpus limits.
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip \
        file binutils xxd \
        && rm -rf /var/lib/apt/lists/*

# Optional heavier tools (uncomment as needed; keeps the base image lean):
# RUN apt-get update && apt-get install -y --no-install-recommends \
#         radare2 binwalk exiftool tshark steghide john \
#         && rm -rf /var/lib/apt/lists/*

# Run as an unprivileged user; the host also drops caps and blocks the network.
RUN useradd --create-home --uid 10001 runner
USER runner
WORKDIR /work

# Default: do nothing. FlagForge supplies the exact argv to execute.
ENTRYPOINT []
CMD ["/bin/true"]
