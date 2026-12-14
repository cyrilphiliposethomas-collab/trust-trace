import sqlite3
import json
from datetime import datetime
from config import Config


def get_db_connection():
    conn = sqlite3.connect(Config.SQLITE_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            input_content TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            scam_category TEXT NOT NULL,
            indicators_json TEXT NOT NULL,
            recommendations_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def save_scan_result(scan_type, input_content, result):
    conn = get_db_connection()
    cursor = conn.cursor()

    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    indicators_json = json.dumps(result["indicators"])
    recommendations_json = json.dumps(result["recommendations"])

    cursor.execute("""
        INSERT INTO scan_history (
            scan_type, input_content, risk_score, risk_level,
            scam_category, indicators_json, recommendations_json, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_type,
        input_content,
        result["risk_score"],
        result["risk_level"],
        result["scam_category"],
        indicators_json,
        recommendations_json,
        created_at
    ))

    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return scan_id


def get_scan_by_id(scan_id):
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
    conn.close()

    if not row:
        return None

    return {
        "id": row["id"],
        "scan_type": row["scan_type"],
        "input_content": row["input_content"],
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "scam_category": row["scam_category"],
        "indicators": json.loads(row["indicators_json"]),
        "recommendations": json.loads(row["recommendations_json"]),
        "created_at": row["created_at"]
    }


def get_all_scans():
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM scan_history ORDER BY id DESC").fetchall()
    conn.close()

    scans = []
    for row in rows:
        scans.append({
            "id": row["id"],
            "scan_type": row["scan_type"],
            "input_content": row["input_content"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "scam_category": row["scam_category"],
            "created_at": row["created_at"]
        })
    return scans
