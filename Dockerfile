# Containerized FlagForge CLI (the tool itself — distinct from the untrusted
# sandbox image in sandbox/Dockerfile).
#
#   docker build -t flagforge:latest .
#   docker run --rm -v "$PWD/challenges:/work" flagforge:latest solve /work/xor/cipher.hex
FROM python:3.12-slim

WORKDIR /app

# Install deps first for better layer caching.
COPY pyproject.toml README.md ./
COPY flagforge ./flagforge
RUN pip install --no-cache-dir ".[all]"

# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 ff
USER ff

ENTRYPOINT ["flagforge"]
CMD ["--help"]
