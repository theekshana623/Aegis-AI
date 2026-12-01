web: python scripts/seed_platform_db.py instance/aegis.db && gunicorn -b 0.0.0.0:$PORT -w 2 "aegis.server.app:create_app()"
