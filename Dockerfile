# Aegis Research AI — functional platform container.
# Seeds a genuine demo session (real engine jobs) into SQLite, then serves the
# multi-user platform with gunicorn.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_DB=/app/instance/aegis.db \
    AEGIS_UPLOADS=/app/instance/uploads \
    PORT=8000

WORKDIR /app

# System deps:
#   clang            -> embedded Clang-AST analyzer (else regex fallback)
#   binutils/file    -> ELF symbol/type analysis (readelf/nm/objdump/strings/file)
#   libpango/libffi… -> WeasyPrint PDF rendering
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang binutils file \
      libpango-1.0-0 libpangocairo-1.0-0 libcairo2 libgdk-pixbuf-2.0-0 libffi-dev shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

COPY requirements-web.txt ./
RUN pip install --no-cache-dir -r requirements-web.txt

COPY . .

EXPOSE 8000

# Seed a genuine demo session at container start, then serve the platform.
# Set AEGIS_SECRET_KEY (and optionally AEGIS_LLM_API_KEY) at runtime.
CMD ["sh", "-c", "python scripts/seed_platform_db.py \"$AEGIS_DB\" && exec gunicorn -b 0.0.0.0:${PORT} -w 2 --access-logfile - 'aegis.server.app:create_app()'"]
