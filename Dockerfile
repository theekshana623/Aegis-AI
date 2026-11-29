# Aegis Research AI — web dashboard container.
# Builds a self-contained image that seeds a real Aegis session (via the engine)
# into SQLite, then serves the read-only dashboard with gunicorn.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_DB=/app/instance/aegis.db \
    PORT=8000

WORKDIR /app

# System deps: clang enables the embedded AST analyzer at runtime (optional; the
# engine falls back to regex if absent). Kept minimal for image size.
RUN apt-get update && apt-get install -y --no-install-recommends clang \
    && rm -rf /var/lib/apt/lists/*

COPY requirements-web.txt ./
RUN pip install --no-cache-dir -r requirements-web.txt

COPY . .

EXPOSE 8000

# Seed a genuine session at container start, then serve read-only.
CMD ["sh", "-c", "python scripts/seed_dashboard_db.py \"$AEGIS_DB\" && exec gunicorn -b 0.0.0.0:${PORT} -w 2 --access-logfile - 'aegis.webui.app:create_app()'"]
