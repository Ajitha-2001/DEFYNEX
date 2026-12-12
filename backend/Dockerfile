FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DEFYNEX_DB_PATH=/app/data/Defynex.db

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code is owned by root and read-only to the app user;
# only /app/data (the SQLite volume) is writable.
COPY app ./app
COPY seed_data.py ./
COPY sample_logs ./sample_logs
RUN useradd --system --uid 10001 --no-create-home defynex \
 && mkdir -p /app/data && chown defynex:defynex /app/data

USER defynex
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health',timeout=3).status==200 else 1)"

# One worker: rate-limit counters are per-process. --proxy-headers is
# deliberately NOT used; set DEFYNEX_TRUSTED_PROXY_HOPS instead.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--workers", "1"]
