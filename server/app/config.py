import os


def need(name):
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} is not set. Run ./setup.sh to create .env")
    return value


DATABASE_URL = need("DATABASE_URL")
SECRET_KEY = need("SECRET_KEY")
PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://localhost:8090").rstrip("/")
POLL_MINUTES = int(os.environ.get("POLL_MINUTES", "10"))
RESCAN_HOURS = int(os.environ.get("RESCAN_HOURS", "24"))
DB_UPDATE_HOURS = int(os.environ.get("DB_UPDATE_HOURS", "24"))
MAX_REPO_MB = int(os.environ.get("MAX_REPO_MB", "2048"))
SCANNER_IMAGE = os.environ.get("SCANNER_IMAGE", "gatecube-scanner:local")
SCAN_RUNTIME = os.environ.get("SCAN_RUNTIME") or None
