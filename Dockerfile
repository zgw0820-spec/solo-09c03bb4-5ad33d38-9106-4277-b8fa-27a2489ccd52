FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install dependencies first for better layer caching.
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY app /app/app
COPY scripts /app/scripts

# Runtime spill directory for the resident-ledger cap; owned by the
# unprivileged user so the named compose volume inherits writable ownership.
RUN mkdir -p /app/.spill-ledgers

# Run as an unprivileged user (all published ports are > 1024).
RUN useradd --create-home --uid 10001 netflow \
    && chown -R netflow:netflow /app
USER netflow

EXPOSE 8000/tcp 9995/udp

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2).status == 200 else 1)"

# Single process serves the FastAPI control plane and the NetFlow UDP listener.
CMD ["python", "-m", "app.main"]
