import os


class Config:
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    SECRET_KEY = os.environ.get("SECRET_KEY", "trust-trace-dev-secret-key-2026")
    SQLITE_DB_PATH = os.path.join(BASE_DIR, "database", "trust_trace.db")
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    REPORT_FOLDER = os.path.join(BASE_DIR, "reports")
