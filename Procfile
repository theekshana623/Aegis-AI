web: python scripts/seed_dashboard_db.py instance/aegis.db && gunicorn -b 0.0.0.0:$PORT -w 2 "aegis.webui.app:create_app()"
