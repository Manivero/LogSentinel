# syntax=docker/dockerfile:1
#
# Multi-stage build: a "builder" stage compiles/installs Python
# dependencies into a virtualenv, and the final stage copies only that
# virtualenv plus the application source - no compilers, build tools, or
# pip cache end up in the shipped image.

# ---------------------------------------------------------------------------
# Stage 1: builder
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

WORKDIR /build

# Build tools are needed transiently for a couple of dependencies
# (chromadb's native extensions); they are not present in the final image.
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# ---------------------------------------------------------------------------
# Stage 2: runtime
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

# Run as an unprivileged user. No extra OS packages are installed in the
# runtime stage: everything the application needs is in the virtualenv
# copied from the builder.
RUN groupadd --gid 1000 analyzer \
    && useradd --uid 1000 --gid analyzer --shell /bin/bash --create-home analyzer

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY --chown=analyzer:analyzer main.py VERSION ./
COPY --chown=analyzer:analyzer src/ ./src/
COPY --chown=analyzer:analyzer config/ ./config/

# Mount points for the user's own log files, generated reports, the AI
# response cache, and an optional custom knowledge directory - all kept
# outside the image itself so they survive container recreation and are
# easy to bind-mount from the host (see docker-compose.yml).
RUN mkdir -p /logs /reports /home/analyzer/.ai-log-analyzer/cache \
             /home/analyzer/.ai-log-analyzer/knowledge_index /knowledge_data \
    && chown -R analyzer:analyzer /logs /reports /home/analyzer/.ai-log-analyzer /knowledge_data

USER analyzer

ENV AI_LOG_ANALYZER_OLLAMA_HOST=http://ollama:11434

# "Healthy" means the application process itself is functional - not that
# a live Ollama server is reachable, since the analyzer is designed to
# degrade gracefully when Ollama isn't available (see PROGRESS.md).
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python main.py --help > /dev/null 2>&1 || exit 1

ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
